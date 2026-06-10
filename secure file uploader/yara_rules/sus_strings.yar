rule SuspiciousStrings
{
    strings:
        $powershell = "powershell"
        $cmd = "cmd.exe"
        $base64 = "base64"
        $wget = "wget"
        $curl = "curl"

    condition:
        any of them
}