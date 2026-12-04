rule Lab_Test_Marker
{
    strings:
        $a = "LAB_TEST_MALICIOUS_MARKER"
    condition:
        $a
}

rule Office_AutoRun_Shell
{
    strings:
        $auto = "AutoOpen" nocase
        $shell = "Shell(" nocase
    condition:
        all of them
}
