rule Test_Malware_Indicator {
    meta:
        description = "Test YARA rule for malware detection"
        author = "BONEHOUND Team"
        hash = "test123"
        tags = "trojan backdoor"
    
    strings:
        $str1 = "malicious" ascii
        $str2 = "payload" ascii
        $hex1 = { 4D 5A 90 00 03 }
    
    condition:
        any of them
}
