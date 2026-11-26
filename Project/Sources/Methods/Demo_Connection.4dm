//%attributes = {"invisible":true}
/*  The connection object built from the Explorer form's fields.

    An empty bind DN means an anonymous bind: the component then needs
    mech: "anonymous" instead of a bindDN/password pair.

    The component's caCert option takes PEM text, not a path. The form field
    holds the fixture's certificate path for readability; a path that exists
    is read here, so pasting raw PEM into the field works just as well.
*/
#DECLARE()->$connection : Object

var $uris : Collection
var $cert : 4D.File

$uris:=New collection("ldaps://localhost:1636"; "ldap://localhost:1389")

$connection:=New object
$connection.uri:=Demo_Choice($uris; Form.dropUri.index)

If (Form.caCert#"")
	$connection.caCert:=Form.caCert
	If (Position("/"; Form.caCert)>0)
		$cert:=File(Form.caCert; fk posix path)
		If ($cert.exists)
			$connection.caCert:=$cert.getText()
		End if
	End if
End if

If (Form.bindDN="")
	$connection.mech:="anonymous"
Else
	$connection.bindDN:=Form.bindDN
	If (Form.password#"")
		$connection.password:=Form.password
	End if
End if
