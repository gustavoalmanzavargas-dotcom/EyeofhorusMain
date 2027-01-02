rule EyeOfHorus_EICAR_Test_File
{
    meta:
        description = "EICAR standard anti-virus test file"
        author = "Cyverax Horus Shield"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
