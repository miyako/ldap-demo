//%attributes = {"invisible":true}
/*  Initial form state for the Explorer window.

    The defaults describe the local fixture exactly as tools/ldap-fixture
    starts it; they are hints, not hidden configuration — every field stays
    editable in the window.
*/
#DECLARE()

Form.dropUri:=New object
Form.dropUri.list:=New collection("ldaps://localhost:1636"; "ldap://localhost:1389 (StartTLS)")
Form.dropUri.index:=0

Form.dropScope:=New object
Form.dropScope.list:=New collection("base"; "one"; "sub"; "children")
Form.dropScope.index:=2

Form.base:="DC=demo,DC=example"
Form.bindDN:="CN=Demo Admin,OU=People,DC=demo,DC=example"
Form.password:="demo-secret"
Form.caCert:=Demo_FixtureCertPath
Form.filter:="(objectClass=inetOrgPerson)"
Form.sizeLimit:="0"
Form.dn:="CN=Temp Person,OU=Scratch,DC=demo,DC=example"
Form.attr:="description"
Form.value:="written by the demo"
Form.newRdn:="CN=Renamed Person"
Form.log:=""
Form.results:=""
Form.atlas:=""

If (Form.caCert="")
	Form.statusText:="Fixture certificate not found — start tools/ldap-fixture first (see README)"
Else
	Form.statusText:="Ready — the fixture serves both URIs in the drop-down; try Probe first"
End if
