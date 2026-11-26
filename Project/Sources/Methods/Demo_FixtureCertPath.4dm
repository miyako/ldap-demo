//%attributes = {"invisible":true}
/*  Path of the fixture's self-signed certificate, as a POSIX path.

    Get 4D folder(Database folder) returns the repository root (the parent of
    Project/), so tools/ hangs directly off it. An empty result means the
    fixture has never run on this machine.
*/
#DECLARE()->$path : Text

var $dbFolder : 4D.Folder

$dbFolder:=Folder(Get 4D folder(Database folder))
$path:=$dbFolder.path+"tools/ldap-fixture/run/fixture-cert.pem"

If (Not(File($path; fk posix path).exists))
	$path:=""
End if
