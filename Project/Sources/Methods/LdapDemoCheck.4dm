//%attributes = {"invisible":true}
/*  Record one smoke test case; a failure never stops the run. */
#DECLARE($report : Object; $name : Text; $ok : Boolean; $detail : Text)

var $case : Object

$case:=New object
$case.name:=$name
$case.ok:=$ok
$case.detail:=$detail
$report.cases.push($case)

If (Not($ok))
	$report.success:=False
End if
