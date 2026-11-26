//%attributes = {"invisible":true}
/*  One-line description of a component result, for log and atlas.

    The interesting part of a failure is the classification: error.code says
    which layer failed and error.resultCode carries the server's LDAP code.
*/
#DECLARE($result : Object)->$text : Text

var $base : Text
var $message : Text

If ($result.ok)
	$text:="ok"
Else
	$base:=$result.error.code
	$text:=$base
	If (Value type($result.error.resultCode)=Is longint)
		$text:=$text+" ("+String($result.error.resultCode)+")"
	End if
	$message:=""
	If (Value type($result.error.message)=Is text)
		$message:=$result.error.message
	End if
	// the component's message usually repeats the classification ("ldap: …")
	// and can carry a second detail line that echoes the CLI's stderr; keep
	// the description single-line: dedupe the prefix, keep the first line
	If (Position($base+": "; $message)=1)
		$message:=Substring($message; Length($base)+3)
	End if
	If (Position("\n"; $message)>0)
		$message:=Substring($message; 1; Position("\n"; $message)-1)
	End if
	$text:=$text+": "+$message
End if
