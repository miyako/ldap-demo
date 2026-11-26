//%attributes = {"invisible":true}
/*  The CA certificate as the component expects it: PEM text or base64 DER.

    The form field holds the fixture's certificate PATH for readability; a
    path that exists is read here, so pasting raw PEM into the field works
    just as well. Anything that is neither a readable path nor PEM text is
    passed through unchanged — the component's own validation then reports
    the problem in its own words.
*/
#DECLARE()->$pem : Text

var $cert : 4D.File

$pem:=Form.caCert

If ($pem#"")
	If (Position("/"; $pem)>0)
		$cert:=File($pem; fk posix path)
		If ($cert.exists)
			$pem:=$cert.getText()
		End if
	End if
End if
