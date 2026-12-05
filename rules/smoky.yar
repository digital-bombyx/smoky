/*
 * Встроенные правила smoky. Собираются в бинарник и работают даже без
 * скачанной базы YARA Forge (`smoky-cli update-rules`).
 */

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless, used to check that the scanner works)"
        author = "smoky"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
        score = 100

    strings:
        // Строка разбита на две части, чтобы сам этот файл и exe со
        // встроенными правилами не выглядели для других антивирусов
        // как тестовый файл EICAR
        $head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        $tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $head at 0 and $tail at 28 and filesize < 128
}
