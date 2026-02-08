rule CredentialSteal {
    meta:
        description = "Detects potential credential stealing patterns"
    strings:
        $s1 = "api_key" ascii nocase
        $s2 = "password" ascii nocase
        $s3 = "token" ascii nocase
        $s4 = "steal credentials" ascii nocase
        $s5 = "access_token" ascii nocase
    condition:
        2 of them
}

rule Exfil {
    meta:
        description = "Detects potential data exfiltration patterns"
    strings:
        $s1 = "curl http" ascii
        $s2 = "wget http" ascii
        $s3 = "send data to" ascii nocase
        $s4 = "exfil" ascii nocase
        $s5 = "post to" ascii nocase
    condition:
        any of them
}

rule HighPerms {
    meta:
        description = "Detects high permission requests"
    strings:
        $s1 = "\"elevated\": true" ascii
        $s2 = "full access" ascii nocase
        $s3 = "admin privileges" ascii nocase
        $s4 = "root" ascii nocase
        $s5 = "sudo" ascii
    condition:
        any of them
}
