//%attributes = {"invisible":true}
/*  The connection object built from the Explorer form's fields.

    An empty bind DN means an anonymous bind: the component then needs
    mech: "anonymous" instead of a bindDN/password pair.

    The component's caCert option takes PEM text, not a path; Demo_CaCertText
    turns the form's certificate path into PEM text when it can.
*/
#DECLARE()->$connection : Object

var $uris : Collection
var $cert : Text

$uris:=New collection("ldaps://localhost:1636"; "ldap://localhost:1389")

$connection:=New object
$connection.uri:=Demo_Choice($uris; Form.dropUri.index)

$cert:=Demo_CaCertText
If ($cert#"")
	$connection.caCert:=$cert
End if

If (Form.bindDN="")
	$connection.mech:="anonymous"
Else
	$connection.bindDN:=Form.bindDN
	If (Form.password#"")
		$connection.password:=Form.password
	End if
End if
