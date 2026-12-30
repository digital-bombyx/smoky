//! Проверка файлов: Authenticode-подпись (встроенная и каталожная) и SHA-256.
//! Реализует `smoky_analysis::FileInspector`.

use sha2::{Digest, Sha256};
use smoky_analysis::FileInspector;
use smoky_core::ioc::IocSet;
use smoky_core::snapshot::SignatureInfo;
use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};

/// Проверка файлов с кэшем по пути: одну и ту же программу
/// (десятки экземпляров chrome.exe) проверяем один раз.
#[derive(Default)]
pub struct WinFiles {
    sig_cache: Mutex<HashMap<String, SignatureInfo>>,
    iocs: Option<Arc<IocSet>>,
}

impl WinFiles {
    pub fn new() -> Self {
        Self::default()
    }

    /// Подписи сверяются с блок-листом сертификатов abuse.ch.
    pub fn with_iocs(iocs: Arc<IocSet>) -> Self {
        Self {
            iocs: Some(iocs),
            ..Self::default()
        }
    }
}

impl FileInspector for WinFiles {
    fn signature(&self, path: &str) -> SignatureInfo {
        let key = path.to_lowercase();
        if let Some(s) = self.sig_cache.lock().unwrap().get(&key) {
            return s.clone();
        }
        let mut info = if std::path::Path::new(path).is_file() {
            verify(path)
        } else {
            SignatureInfo::not_found()
        };
        if let Some(iocs) = &self.iocs {
            info.apply_blocklist(iocs);
        }
        self.sig_cache.lock().unwrap().insert(key, info.clone());
        info
    }

    fn sha256(&self, path: &str) -> Option<String> {
        sha256_file(path)
    }

    /// Без проверки подписи: цели всех служб и задач проверять через
    /// WinVerifyTrust было бы долго. Ошибку доступа считаем «есть»:
    /// пропавшим файл называем только при явном NotFound.
    fn exists(&self, path: &str) -> bool {
        match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        }
    }

    fn version(&self, path: &str) -> Option<smoky_core::snapshot::VersionInfo> {
        version(path)
    }

    fn zone(&self, path: &str) -> Option<smoky_core::motw::ZoneInfo> {
        smoky_core::motw::read(path)
    }
}

/// Сведения о версии из ресурсов файла. `None` — их нет.
#[cfg(windows)]
pub fn version(path: &str) -> Option<smoky_core::snapshot::VersionInfo> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VerQueryValueW, FILE_VER_GET_NEUTRAL,
    };
    let file = HSTRING::from(path);
    let mut unused = 0u32;
    // SAFETY: размер буфера — тот, что назвала сама Windows.
    let data = unsafe {
        let size = GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, &file, &mut unused);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoExW(
            FILE_VER_GET_NEUTRAL,
            &file,
            None,
            size,
            data.as_mut_ptr().cast(),
        )
        .ok()?;
        data
    };
    let query = |block: &str| -> Option<(*const u16, usize)> {
        let mut at = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: data живёт дольше указателя, который возвращает запрос.
        let ok = unsafe {
            VerQueryValueW(
                data.as_ptr().cast(),
                PCWSTR(HSTRING::from(block).as_ptr()),
                &mut at,
                &mut len,
            )
        };
        (ok.as_bool() && !at.is_null()).then_some((at as *const u16, len as usize))
    };
    // Языки, которые называет сам файл, затем обычные английские
    let mut languages = Vec::new();
    if let Some((at, bytes)) = query(r"\VarFileInfo\Translation") {
        for i in 0..(bytes / 4).min(16) {
            // SAFETY: Windows вернула длину блока в байтах, читаем внутри неё.
            let (lang, page) = unsafe {
                (
                    at.add(i * 2).read_unaligned(),
                    at.add(i * 2 + 1).read_unaligned(),
                )
            };
            languages.push(format!("{lang:04x}{page:04x}"));
        }
    }
    languages.extend(["040904b0", "040904e4", "000004b0"].map(String::from));
    let text = |name: &str| {
        languages
            .iter()
            .find_map(|l| {
                let (at, len) = query(&format!(r"\StringFileInfo\{l}\{name}"))?;
                // SAFETY: длина в символах получена вместе с указателем.
                let chars = unsafe { std::slice::from_raw_parts(at, len) };
                let end = chars.iter().position(|c| *c == 0).unwrap_or(len);
                let s = String::from_utf16_lossy(&chars[..end]).trim().to_string();
                (!s.is_empty()).then_some(s)
            })
            .unwrap_or_default()
    };
    Some(smoky_core::snapshot::VersionInfo {
        company: text("CompanyName"),
        product: text("ProductName"),
        original_name: text("OriginalFilename"),
    })
}

#[cfg(not(windows))]
pub fn version(_path: &str) -> Option<smoky_core::snapshot::VersionInfo> {
    None
}

/// SHA-256 файла в верхнем регистре hex (как Get-FileHash).
pub fn sha256_file(path: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode_upper(h.finalize()))
}

/// Подпись файла (Authenticode, встроенная или каталожная).
#[cfg(not(windows))]
pub fn verify(_path: &str) -> SignatureInfo {
    SignatureInfo {
        status: "Unsupported".into(),
        signer: String::new(),
        trusted: false,
        ..Default::default()
    }
}

/// Подпись файла (Authenticode, встроенная или каталожная).
#[cfg(windows)]
pub fn verify(path: &str) -> SignatureInfo {
    win::verify(path)
}

#[cfg(windows)]
mod win {
    use sha2::Digest;
    use smoky_core::snapshot::SignatureInfo;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;
    /// Список отзыва не получить офлайн (кэш пуст) — подпись в остальном
    /// валидна; считаем доверенной, но помечаем в статусе.
    const CRYPT_E_NO_REVOCATION_CHECK: i32 = 0x80092012u32 as i32;
    const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x80092013u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B010Cu32 as i32;
    /// Подпись есть, но хэш файла с ней не сходится: файл изменили после
    /// подписания.
    const TRUST_E_BAD_DIGEST: i32 = 0x80096010u32 as i32;
    /// BCRYPT_SHA256_ALGORITHM
    const SHA256_ALG: PCWSTR = windows::core::w!("SHA256");
    /// BCRYPT_SHA1_ALGORITHM: каталоги части драйверов Windows (печать)
    /// перечисляют файлы только по SHA-1.
    const SHA1_ALG: PCWSTR = windows::core::w!("SHA1");

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Проверить подпись: сначала встроенную, затем по каталогам Windows
    /// (многие системные файлы подписаны только каталогом — так же делает
    /// Get-AuthenticodeSignature).
    pub fn verify(path: &str) -> SignatureInfo {
        let path_w = wide(path);
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(path_w.as_ptr()),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            // Отзыв по всей цепочке, но только из кэша CRL/OCSP: без сети
            // и без зависаний. Украденные и отозванные сертификаты иначе
            // считались бы доверенными.
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };
        let status = run(&mut data);
        if status == TRUST_E_NOSIGNATURE
            || status == TRUST_E_SUBJECT_FORM_UNKNOWN
            || status == TRUST_E_PROVIDER_UNKNOWN
        {
            // Состояние WinVerifyTrust закрывается и для неподписанных
            // файлов — иначе утечка на каждом файле
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            run(&mut data);
            if let Some(info) = [SHA256_ALG, SHA1_ALG]
                .into_iter()
                .find_map(|alg| verify_catalog(&path_w, alg))
            {
                return info;
            }
            return SignatureInfo {
                status: "NotSigned".into(),
                signer: String::new(),
                trusted: false,
                ..Default::default()
            };
        }
        to_info(status, data)
    }

    /// WinVerifyTrust с сохранением состояния (для имени подписанта).
    fn run(data: &mut WINTRUST_DATA) -> i32 {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: data и всё, на что он указывает, живут до конца вызова.
        unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &mut action,
                data as *mut _ as *mut c_void,
            )
        }
    }

    fn to_info(status: i32, mut data: WINTRUST_DATA) -> SignatureInfo {
        let unchecked =
            status == CRYPT_E_NO_REVOCATION_CHECK || status == CRYPT_E_REVOCATION_OFFLINE;
        let ok = status == 0 || unchecked;
        let (name, cert_sha256) = signer_cert(&data);
        let signer = if ok { name } else { String::new() };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        run(&mut data);
        SignatureInfo {
            status: match status {
                0 => "Valid".into(),
                _ if unchecked => "Valid (revocation not checked)".into(),
                CERT_E_REVOKED => "Revoked".into(),
                TRUST_E_BAD_DIGEST => smoky_core::snapshot::SIG_HASH_MISMATCH.into(),
                _ => format!("Invalid (0x{:08X})", status as u32),
            },
            signer,
            trusted: ok,
            cert_sha256,
            ..Default::default()
        }
    }

    /// Имя подписанта (`CN=…`) и SHA-256 его сертификата.
    fn signer_cert(data: &WINTRUST_DATA) -> (String, String) {
        let none = || (String::new(), String::new());
        // SAFETY: hWVTStateData выдан WinVerifyTrust и ещё не закрыт;
        // указатели проверяются на null перед разыменованием, длина
        // pbCertEncoded — из той же структуры.
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if prov.is_null() {
                return none();
            }
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
                return none();
            }
            let cert = (*(*sgnr).pasCertChain).pCert;
            if cert.is_null() {
                return none();
            }
            let mut buf = [0u16; 256];
            let n =
                CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
            let s = String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)]);
            let ctx = &*cert;
            let sha = if ctx.pbCertEncoded.is_null() {
                String::new()
            } else {
                let der = std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize);
                hex::encode(sha2::Sha256::digest(der))
            };
            let name = if s.is_empty() { s } else { format!("CN={s}") };
            (name, sha)
        }
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: дескриптор получен из CreateFileW и закрывается один раз.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn verify_catalog(path_w: &[u16], alg: PCWSTR) -> Option<SignatureInfo> {
        // SAFETY: все ресурсы освобождаются ниже в обратном порядке;
        // буферы живут до конца функции.
        unsafe {
            let file = Handle(
                CreateFileW(
                    PCWSTR(path_w.as_ptr()),
                    FILE_GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
                .ok()?,
            );

            let mut admin = 0isize;
            CryptCATAdminAcquireContext2(&mut admin, None, alg, None, None).ok()?;

            let mut hash_len = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file.0, &mut hash_len, None, None);
            let mut hash = vec![0u8; hash_len as usize];
            let result = if hash_len > 0
                && CryptCATAdminCalcHashFromFileHandle2(
                    admin,
                    file.0,
                    &mut hash_len,
                    Some(hash.as_mut_ptr()),
                    None,
                )
                .is_ok()
            {
                let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
                if cat == 0 {
                    None
                } else {
                    let mut cat_info = CATALOG_INFO {
                        cbStruct: size_of::<CATALOG_INFO>() as u32,
                        ..Default::default()
                    };
                    let info = if CryptCATCatalogInfoFromContext(cat, &mut cat_info, 0).is_ok() {
                        let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                        let tag_w = wide(&tag);
                        let mut wc = WINTRUST_CATALOG_INFO {
                            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                            pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
                            pcwszMemberTag: PCWSTR(tag_w.as_ptr()),
                            pcwszMemberFilePath: PCWSTR(path_w.as_ptr()),
                            hMemberFile: file.0,
                            pbCalculatedFileHash: hash.as_mut_ptr(),
                            cbCalculatedFileHash: hash_len,
                            hCatAdmin: admin,
                            ..Default::default()
                        };
                        let mut data = WINTRUST_DATA {
                            cbStruct: size_of::<WINTRUST_DATA>() as u32,
                            dwUIChoice: WTD_UI_NONE,
                            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
                            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                            dwUnionChoice: WTD_CHOICE_CATALOG,
                            Anonymous: WINTRUST_DATA_0 { pCatalog: &mut wc },
                            dwStateAction: WTD_STATEACTION_VERIFY,
                            ..Default::default()
                        };
                        let status = run(&mut data);
                        let mut info = to_info(status, data);
                        if info.trusted {
                            info.status = "Valid (catalog)".into();
                        }
                        Some(info)
                    } else {
                        None
                    };
                    let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                    info
                }
            } else {
                None
            };
            let _ = CryptCATAdminReleaseContext(admin, 0);
            result
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn version_info_of_a_windows_file() {
        let v = super::version(r"C:\Windows\System32\cmd.exe").unwrap();
        assert_eq!(v.company, "Microsoft Corporation");
        assert!(v.product.contains("Operating System"), "{v:?}");
        assert!(
            v.original_name.to_lowercase().starts_with("cmd.exe"),
            "{v:?}"
        );
        assert!(super::version(r"C:\Windows\win.ini").is_none());
        assert!(super::version(r"C:\no\such.exe").is_none());
    }

    #[test]
    fn printer_driver_in_a_sha1_catalog_is_signed() {
        let file = r"C:\Windows\System32\spool\drivers\x64\3\PrintConfig.dll";
        // Появляется вместе с первым принтером Windows
        if std::path::Path::new(file).exists() {
            let sig = super::verify(file);
            assert!(sig.trusted && sig.signer.contains("Microsoft"), "{sig:?}");
        }
    }
}
