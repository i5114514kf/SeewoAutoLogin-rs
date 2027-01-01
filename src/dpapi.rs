//! DPAPI 密码加密（Windows `crypt32.dll`）。
//!
//! 与 C# 参考实现 `SeewoAutoLogin/Services/SecureStore.cs` 的关系：
//!
//! - 旧格式（`dpapi:` 前缀）：`ProtectedData.Protect(data, LegacyEntropy, CurrentUser)`，
//!   存储为 `dpapi:` + 标准 Base64（含 `=` padding）。本模块 [`protect`] / [`unprotect`]
//!   与该格式完全互通（同一 entropy、同为 CurrentUser 作用域）。
//! - 历史无前缀格式：C# `TryDecryptLegacy` 先按同一 entropy 尝试 DPAPI 解密，失败则按明文处理；
//!   本模块 [`unprotect`] 对无前缀输入采取同样策略，便于旧配置迁移。
//! - C# 当前版本写入的是 `v2:` 格式（AES-256-GCM，密钥是 `credential.key` 里由 DPAPI
//!   包裹的随机主密钥），不在本模块职责内：[`is_protected`] 会把 `v2:` 识别为密文
//!   （避免调用方把它当明文密码使用），但 [`unprotect`] 对 `v2:` 返回明确错误。
//!   需要读取 C# 新格式时，应另行实现 AES-256-GCM 解密（见 `SecureStore.DecryptV2`）。
//!
//! 只做 Win32 FFI（crypt32 / kernel32），不引入额外 crate。

use std::ffi::c_void;
use std::ptr;

/// C# `SecureStore.LegacyPrefix`
pub const DPAPI_PREFIX: &str = "dpapi:";

/// C# `SecureStore.V2Prefix`（本模块只识别、不解密）
const V2_PREFIX: &str = "v2:";

/// C# `SecureStore.LegacyEntropy`：`Encoding.UTF8.GetBytes("com.seewo-autologin/pwd/v2")`
const LEGACY_ENTROPY: &[u8] = b"com.seewo-autologin/pwd/v2";

/// 与 .NET `ProtectedData` 一致：禁止 DPAPI 弹 UI（不影响密文内容）
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x0000_0001;

// ---------------------------------------------------------------------------
// 公开 API
// ---------------------------------------------------------------------------

/// 加密明文，返回 C# 兼容的 `dpapi:` + Base64(DPAPI 密文)。
///
/// - 作用域：当前用户（不传 `CRYPTPROTECT_LOCAL_MACHINE`）。
/// - 可选熵：固定为 C# 的 `LegacyEntropy`，因此 C# `SecureStore.DecryptLegacy` /
///   `TryDecryptLegacy` 可以直接解开这里写出的数据。
/// - 空串约定与 C# `SecureStore.Encrypt` 一致：空串直接返回空串，不生成密文。
pub fn protect(plain: &str) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let cipher = protect_bytes(plain.as_bytes(), LEGACY_ENTROPY)?;
    Ok(format!("{DPAPI_PREFIX}{}", base64_encode(&cipher)))
}

/// 解密 [`protect`] 的输出，并兼容两类旧数据。
///
/// - `dpapi:` 前缀：Base64 解码后按同一 entropy 调 DPAPI；Base64 非法或解密失败返回错误。
/// - `v2:` 前缀：C# 当前格式，本模块不支持，返回明确错误（不能当明文用）。
/// - 无前缀：先按历史无前缀 DPAPI 密文尝试解密（与 C# `TryDecryptLegacy` 一致），
///   失败则按未加密的旧明文原样返回。
/// - 空串约定与 C# `SecureStore.Decrypt` 一致：空串返回空串。
///
/// 解密结果按 UTF-8 转字符串；非法字节用替换字符处理（与 .NET `Encoding.UTF8.GetString` 一致）。
pub fn unprotect(stored: &str) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }

    if let Some(payload) = stored.strip_prefix(DPAPI_PREFIX) {
        let cipher = base64_decode(payload)
            .map_err(|e| format!("dpapi 密文 Base64 解码失败: {e}"))?;
        let plain = unprotect_bytes(&cipher, LEGACY_ENTROPY)?;
        return Ok(String::from_utf8_lossy(&plain).into_owned());
    }

    if stored.starts_with(V2_PREFIX) {
        return Err(
            "该凭据是 C# 版 v2: 格式（AES-256-GCM 主密钥），本模块只处理 DPAPI 格式，无法解密"
                .to_string(),
        );
    }

    // 无前缀：旧数据。先尝试历史 DPAPI 密文，失败再当明文原样返回。
    // 目标是明文时，这一步通常只会得到一次“Base64 非法”或 DPAPI 失败，不会改变原值。
    if let Ok(cipher) = base64_decode(stored) {
        if let Ok(plain) = unprotect_bytes(&cipher, LEGACY_ENTROPY) {
            return Ok(String::from_utf8_lossy(&plain).into_owned());
        }
    }
    Ok(stored.to_string())
}

/// 是否为已知的加密存储值（`dpapi:` 或 C# 的 `v2:`）。
///
/// `v2:` 也返回 true，确保调用方不会把 C# 新版密文当明文使用；
/// 但本模块不解密 v2，[`unprotect`] 会返回错误。
pub fn is_protected(stored: &str) -> bool {
    stored.starts_with(DPAPI_PREFIX) || stored.starts_with(V2_PREFIX)
}

/// `Account.password` 字段加密的便捷入口：等价于 [`protect`]（空密码保持空串）。
pub fn protect_account_password(plain: &str) -> Result<String, String> {
    protect(plain)
}

/// `Account.password` 字段解密的便捷入口：等价于 [`unprotect`]。
///
/// 返回 `Err` 表示“密文损坏/格式不支持”（调用方应提示凭据失效），
/// 而不是密码错误；未加密的旧明文会原样返回 `Ok`。
pub fn unprotect_account_password(stored: &str) -> Result<String, String> {
    unprotect(stored)
}

// ---------------------------------------------------------------------------
// DPAPI 调用
// ---------------------------------------------------------------------------

/// `CryptProtectData`：返回 DPAPI 密文字节（不含前缀与 Base64）。
fn protect_bytes(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let input = DataBlob::from_slice(plain)?;
    let entropy_blob = DataBlob::from_slice(entropy)?;
    let mut output = OutBlob::default();

    // SAFETY: input / entropy_blob 指向的切片在整个调用期间存活，DPAPI 只读取它们；
    // output 由系统用 LocalAlloc 分配，成功后由 OutBlob 的 Drop 调 LocalFree 释放；
    // 不传 CRYPTPROTECT_LOCAL_MACHINE 即 CurrentUser 作用域。
    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            &entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    };
    if ok == 0 {
        return Err(win32_error("CryptProtectData"));
    }
    Ok(output.to_vec())
}

/// `CryptUnprotectData`：按同一 entropy 解密 DPAPI 密文。
fn unprotect_bytes(cipher: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let input = DataBlob::from_slice(cipher)?;
    let entropy_blob = DataBlob::from_slice(entropy)?;
    let mut output = OutBlob::default();

    // SAFETY: 同 protect_bytes：输入切片在调用期间存活且只读；
    // 不对 ppszDataDescr 请求描述（传 null），输出仍由 LocalFree 释放。
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            &entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    };
    if ok == 0 {
        return Err(win32_error("CryptUnprotectData"));
    }
    Ok(output.to_vec())
}

/// 组装 Win32 错误信息；须在失败后立即调用（内部取 `GetLastError`）。
fn win32_error(operation: &str) -> String {
    let err = std::io::Error::last_os_error();
    let code = err.raw_os_error().unwrap_or(0);
    format!("{operation} 失败（Win32 错误 {code}: {err}）")
}

// ---------------------------------------------------------------------------
// Win32 结构体与 RAII
// ---------------------------------------------------------------------------

/// `DATA_BLOB`（`CRYPT_INTEGER_BLOB`）：`DWORD cbData; BYTE *pbData;`
/// `repr(C)` 自动补齐 64 位下 `cbData` 与指针之间的 4 字节对齐空隙。
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

impl DataBlob {
    /// 由切片构造输入 blob；空切片用空指针（`cbData = 0`）。
    fn from_slice(data: &[u8]) -> Result<Self, String> {
        if data.len() > u32::MAX as usize {
            return Err("数据过长，超出 DATA_BLOB.cbData 的 32 位上限".to_string());
        }
        Ok(Self {
            cb_data: data.len() as u32,
            // 指针只作为 CryptoAPI 的只读输入；若为空数据则传 NULL。
            pb_data: if data.is_empty() {
                ptr::null_mut()
            } else {
                data.as_ptr() as *mut u8
            },
        })
    }
}

/// 输出 blob 的 RAII 包装：Drop 时 `LocalFree`，错误路径也不泄漏。
struct OutBlob(DataBlob);

impl Default for OutBlob {
    fn default() -> Self {
        Self(DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        })
    }
}

impl OutBlob {
    /// 复制系统分配的输出数据；空输出返回空 Vec。
    fn to_vec(&self) -> Vec<u8> {
        let len = self.0.cb_data as usize;
        if self.0.pb_data.is_null() || len == 0 {
            return Vec::new();
        }
        // SAFETY: 输出 blob 由 DPAPI 在调用成功后分配，pb_data 指向 cb_data 个有效字节；
        // 复制进 Vec 后由 OutBlob 的 Drop 负责释放。
        unsafe { std::slice::from_raw_parts(self.0.pb_data, len) }.to_vec()
    }
}

impl Drop for OutBlob {
    fn drop(&mut self) {
        if !self.0.pb_data.is_null() {
            // SAFETY: pb_data 是 DPAPI 用 LocalAlloc 分配的块，只能交给 LocalFree，
            // 且每个 OutBlob 只释放一次（然后就离开作用域）。
            unsafe {
                let _ = LocalFree(self.0.pb_data as *mut c_void);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FFI
// ---------------------------------------------------------------------------

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *const c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *const c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

// ---------------------------------------------------------------------------
// 标准 Base64（带 padding）
//
// base64 不是项目依赖，这里自带实现；字母表与 padding 与 C# `Convert.ToBase64String`
// 完全一致。解码为严格模式：长度须为 4 的倍数，`=` 只能出现在末尾且最多两个，
// 不接受空白字符（C# 写出的数据不会带空白）。
// ---------------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(format!("Base64 长度 {} 不是 4 的倍数", bytes.len()));
    }

    let total_chunks = bytes.len() / 4;
    let mut out = Vec::with_capacity(total_chunks * 3);
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        // 末尾连续 '=' 的个数
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 {
            return Err("Base64 padding 个数超过 2".to_string());
        }
        if pad > 0 && index + 1 != total_chunks {
            return Err("Base64 padding 只能出现在末尾".to_string());
        }

        // 把 4 个字符转成 6 位值；padding 位置保持 0。
        // 非 padding 位置若出现 '='，b64_val 返回 None，下面统一报非法字符。
        let mut values = [0u32; 4];
        for (i, &c) in chunk[..4 - pad].iter().enumerate() {
            values[i] = b64_val(c).ok_or_else(|| format!("Base64 含非法字符 0x{c:02X}"))?;
        }

        let n = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32 + 26),
        b'0'..=b'9' => Some((c - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_matches_rfc4648() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn base64_decode_roundtrip_and_rejects_bad_input() {
        let cases: &[&[u8]] = &[
            b"",
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0u8, 255, 1, 2, 3],
        ];
        for data in cases {
            let encoded = base64_encode(data);
            assert_eq!(base64_decode(&encoded).unwrap(), data.to_vec());
        }

        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");

        for bad in [
            "Zg",        // 缺 padding
            "Zg=",       // 长度为 3
            "====",      // padding 过多
            "Zg===",     // 长度为 5
            "A===",      // padding 过多
            "!!!!",      // 非法字符
            "Zg==Zg==",  // padding 不在末尾
            "Z g==",     // 空白
        ] {
            assert!(
                base64_decode(bad).is_err(),
                "应拒绝非法 Base64: {bad:?}"
            );
        }
    }

    #[test]
    fn protect_unprotect_roundtrip() {
        for plain in [
            "P@ssw0rd!",
            "P@ssw0rd! 中文密码 🔐",
            "a",
            "0123456789abcdef0123456789abcdef",
        ] {
            let stored = protect(plain).expect("CryptProtectData 应成功");
            assert!(stored.starts_with(DPAPI_PREFIX), "应带 dpapi: 前缀");
            assert!(is_protected(&stored));
            assert_ne!(stored, plain, "落盘值不应等于明文");
            assert_eq!(unprotect(&stored).unwrap(), plain);
        }
    }

    #[test]
    fn protect_uses_fresh_randomness() {
        let a = protect("same-password").unwrap();
        let b = protect("same-password").unwrap();
        assert_ne!(a, b, "DPAPI 每次加密应使用新的随机密钥，密文不应相同");
        assert_eq!(unprotect(&a).unwrap(), "same-password");
        assert_eq!(unprotect(&b).unwrap(), "same-password");
    }

    #[test]
    fn empty_string_stays_empty() {
        assert_eq!(protect("").unwrap(), "");
        assert_eq!(unprotect("").unwrap(), "");
        assert!(!is_protected(""));
    }

    #[test]
    fn unprotected_plaintext_is_returned_as_is() {
        for plain in [
            "plain-password",
            "含中文的旧明文",
            "  spaced  ",
            "not-dpapi-at-all",
            "cGFzc3dvcmQ=", // 是合法 Base64 但不是本机 DPAPI 密文，仍应原样返回
        ] {
            assert!(!is_protected(plain));
            assert_eq!(unprotect(plain).unwrap(), plain);
        }
    }

    #[test]
    fn legacy_unprefixed_dpapi_ciphertext_is_decrypted() {
        // 模拟 C# 历史无前缀格式：dpapi: 密文去掉前缀
        let stored = protect("legacy-secret").unwrap();
        let unprefixed = stored.strip_prefix(DPAPI_PREFIX).unwrap();
        assert!(!is_protected(unprefixed));
        assert_eq!(unprotect(unprefixed).unwrap(), "legacy-secret");
    }

    #[test]
    fn malformed_protected_values_return_errors() {
        for bad in [
            "dpapi:",     // 空 Base64 → 空密文，DPAPI 拒绝
            "dpapi:!!!",  // 非法 Base64
            "dpapi:AAAA", // 合法 Base64 但不是有效 DPAPI 密文
            "dpapi:ZjE=", // 合法 Base64 但不是有效 DPAPI 密文
            "dpapi:Zg",   // 缺 padding
        ] {
            assert!(is_protected(bad));
            assert!(
                unprotect(bad).is_err(),
                "应拒绝损坏的 dpapi 密文: {bad:?}"
            );
        }
    }

    #[test]
    fn v2_format_is_recognized_but_not_decryptable_here() {
        let v2 = "v2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(is_protected(v2));
        assert_eq!(
            unprotect(v2).unwrap_err(),
            "该凭据是 C# 版 v2: 格式（AES-256-GCM 主密钥），本模块只处理 DPAPI 格式，无法解密"
        );
    }

    #[test]
    fn account_password_helpers_delegate() {
        let stored = protect_account_password("acct-secret").unwrap();
        assert!(is_protected(&stored));
        assert_eq!(unprotect_account_password(&stored).unwrap(), "acct-secret");
        assert_eq!(protect_account_password("").unwrap(), "");
        assert_eq!(unprotect_account_password("plain").unwrap(), "plain");
    }
}
