// YARA rule for the benign MalTrace TESTCASE executables. Use it in Static analysis → Layout → YARA scan.
rule MalTrace_Testcase_Marker
{
  meta:
    description = "Benign MalTrace TESTCASE fixture marker string"
    author = "MalTrace test fixtures"
  strings:
    $marker = "MALTRACE-TESTCASE-MARKER"
    $mz = { 4D 5A }
  condition:
    $mz at 0 and $marker
}

rule MalTrace_Testcase_Library
{
  meta:
    description = "Benign MalTrace TESTCASE DLL version string"
  strings:
    $v = "maltrace-testcase-library"
  condition:
    $v
}
