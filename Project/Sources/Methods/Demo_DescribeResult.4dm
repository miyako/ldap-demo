//%attributes = {"invisible":true}
/*  One-line description of a component result, for log and atlas.

    The interesting part of a failure is the classification: error.code says
    which layer failed and error.resultCode carries the server's LDAP code.
*/
#DECLARE($result : Object)->$text : Text

If ($result.ok)
	$text:="ok"
Else
	$text:=$result.error.code
	If (Value type($result.error.resultCode)=Is longint)
		$text:=$text+" ("+String($result.error.resultCode)+")"
	End if
	$text:=$text+": "+$result.error.message
End if
