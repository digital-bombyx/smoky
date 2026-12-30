//! Защита ядра: проверка подписи драйверов, список запрещённых уязвимых
//! драйверов, целостность памяти, Secure Boot.
//!
//! Злоумышленники загружают старый подписанный драйвер с уязвимостью
//! (BYOVD) и через него выключают антивирус. Состояние проверки подписей
//! сообщает само ядро: её можно выключить на ходу, не трогая настройки.

use crate::checks::mitre;
use smoky_core::snapshot::SystemSnapshot;
use smoky_core::{Finding, Severity};

pub const CAT: &str = "Kernel Protection";

/// Флаги `SYSTEM_CODEINTEGRITY_INFORMATION`.
const CI_ENABLED: u32 = 0x1;
const CI_TEST_SIGNING: u32 = 0x2;
const CI_DEBUG_MODE: u32 = 0x80;
const CI_MEMORY_INTEGRITY: u32 = 0x400;

pub fn check(snapshot: &SystemSnapshot) -> Vec<Finding> {
    let Some(k) = &snapshot.defense.kernel else {
        // Старый снимок или не Windows
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |severity, message: &str, ids: &[&str]| {
        out.push(
            Finding::new(CAT, severity, message)
                .with_mitre(mitre(ids))
                .with_data(k),
        );
    };
    let ci = |flag| k.code_integrity.map(|v| v & flag != 0);
    if ci(CI_ENABLED) == Some(false) {
        add(
            Severity::Alert,
            "Windows does not check driver signatures: any driver can be loaded into the kernel",
            &["T1553.006", "T1562.001"],
        );
    }
    if ci(CI_TEST_SIGNING) == Some(true) {
        add(
            Severity::Warn,
            "Test signing mode is on: Windows loads drivers signed with a home-made certificate",
            &["T1553.006"],
        );
    }
    if ci(CI_DEBUG_MODE) == Some(true) {
        add(Severity::Info, "Kernel debugging is on", &[]);
    }
    let memory_integrity = ci(CI_MEMORY_INTEGRITY);
    // Нет значения — действует настройка Windows по умолчанию
    if k.driver_blocklist == Some(0) {
        add(
            Severity::Warn,
            "Microsoft's vulnerable driver blocklist is turned off",
            &["T1562.001", "T1068"],
        );
    }
    if memory_integrity == Some(false) {
        add(
            Severity::Info,
            if k.memory_integrity_set == Some(1) {
                "Memory integrity is turned on in the settings but isn't running"
            } else {
                "Memory integrity (core isolation) is off"
            },
            &[],
        );
    }
    match (k.secure_boot, k.secure_boot_capable) {
        (Some(false), Some(true)) => add(
            Severity::Info,
            "Secure Boot is off: Windows can't rule out a changed boot loader",
            &[],
        ),
        (Some(false), _) => add(
            Severity::Info,
            "Secure Boot isn't available on this computer",
            &[],
        ),
        _ => {}
    }
    if out.is_empty() {
        // Утверждаем только то, что удалось узнать
        let mut on = Vec::new();
        if ci(CI_ENABLED) == Some(true) {
            on.push("driver signature checks");
        }
        if memory_integrity == Some(true) {
            on.push("memory integrity");
        }
        if k.driver_blocklist.is_some() {
            on.push("vulnerable driver blocklist");
        }
        if k.secure_boot == Some(true) {
            on.push("Secure Boot");
        }
        out.push(Finding::new(
            CAT,
            Severity::Info,
            if on.is_empty() {
                "Kernel protection state could not be read".to_string()
            } else {
                format!("Kernel protection is on: {}", on.join(", "))
            },
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoky_core::snapshot::KernelProtection;

    fn run(k: KernelProtection) -> Vec<(Severity, String)> {
        let mut s = SystemSnapshot::default();
        s.defense.kernel = Some(k);
        check(&s)
            .into_iter()
            .map(|f| (f.severity, f.message))
            .collect()
    }

    fn good() -> KernelProtection {
        KernelProtection {
            code_integrity: Some(0xf401),
            driver_blocklist: Some(1),
            memory_integrity_set: Some(1),
            secure_boot: Some(true),
            secure_boot_capable: Some(true),
        }
    }

    #[test]
    fn protected_system_is_quiet() {
        let f = run(good());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].0, Severity::Info);
        assert!(f[0].1.contains("Secure Boot"), "{f:?}");
        assert!(check(&SystemSnapshot::default()).is_empty());
        let f = run(KernelProtection::default());
        assert!(f[0].1.contains("could not be read"), "{f:?}");
    }

    #[test]
    fn weakened_kernel_is_reported() {
        let one = |change: fn(&mut KernelProtection)| {
            let mut k = good();
            change(&mut k);
            let f = run(k);
            assert_eq!(f.len(), 1, "{f:?}");
            f[0].0
        };
        assert_eq!(one(|k| k.code_integrity = Some(0xf400)), Severity::Alert);
        assert_eq!(one(|k| k.code_integrity = Some(0xf403)), Severity::Warn);
        assert_eq!(one(|k| k.code_integrity = Some(0x1)), Severity::Info);
        assert_eq!(one(|k| k.driver_blocklist = Some(0)), Severity::Warn);
        assert_eq!(one(|k| k.driver_blocklist = None), Severity::Info);
        assert_eq!(one(|k| k.secure_boot = Some(false)), Severity::Info);
    }
}
