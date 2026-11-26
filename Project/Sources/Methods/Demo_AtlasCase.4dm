//%attributes = {"invisible":true}
/*  Run one failure-atlas case and record its classification.

    The formula is evaluated here, not at the call site, so a case that fails
    never interrupts the dispatching method. Every case is *expected* to fail;
    the interesting output is which layer reported the failure.
*/
#DECLARE($title : Text; $case : Object)

var $result : Object
var $line : Text

$result:=$case.call()

If (Value type(Form.atlas)#Is text)
	Form.atlas:=""
End if

If ($result.ok)
	$line:=$title+" → unexpectedly succeeded"
Else
	$line:=$title+" → "+$result.error.code
	If (Value type($result.error.resultCode)=Is longint)
		$line:=$line+" (resultCode "+String($result.error.resultCode)+")"
	End if
	$line:=$line+" — "+$result.error.message
End if

Form.atlas:=Form.atlas+$line+"\n"
Demo_Log("atlas: "+$line)
