//%attributes = {"invisible":true}
/*  Headless end-to-end test entry point.

    tool4d has no argument channel for a project method, so the runner drops
    demo-test-input.json in the database folder:

      {"uri": "ldaps://…", "uriStartTls": "ldap://…", "base": "…",
       "bindDN": "…", "password": "…", "caCert": "…"}

    and reads demo-test-report.json afterwards. See tools/run_smoke.py.

    Run with:
      tool4d --dataless --skip-onstartup
        --startup-method=LdapDemoTest
        --project=.../ldap-demo.4DProject

    The component's calls are synchronous, so unlike the SerialPort demo this
    test needs no worker: every case runs in this process, in order.
*/
#DECLARE()

var $root : Text
var $report; $input : Object
var $inputFile; $reportFile : 4D.File
var $text : Text

$root:=Get 4D folder(Database folder)
$inputFile:=File($root+"demo-test-input.json"; fk platform path)
$reportFile:=File($root+"demo-test-report.json"; fk platform path)

$report:=New object
$report.success:=True
$report.finished:=False
$report.phase:="boot"
$report.cases:=New collection

If (Not($inputFile.exists))
	$report.success:=False
	$report.finished:=True
	$report.phase:="missing demo-test-input.json"
	$reportFile.setText(JSON Stringify($report))
	QUIT 4D 1
End if

$text:=$inputFile.getText()
ON ERR CALL("Demo_Error"; ek local)
$input:=JSON Parse($text)
ON ERR CALL(""; ek local)
If (Value type($input)#Is object)
	$report.success:=False
	$report.finished:=True
	$report.phase:="unreadable demo-test-input.json"
	$reportFile.setText(JSON Stringify($report))
	QUIT 4D 1
End if

LdapDemoTestCases($input; $report)

$report.finished:=True
$reportFile.setText(JSON Stringify($report))

If ($report.success)
	QUIT 4D 0
End if
QUIT 4D 1
