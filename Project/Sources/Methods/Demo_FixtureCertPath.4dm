//%attributes = {"invisible":true}
/*  Path of the fixture's self-signed certificate, as a POSIX path.

    Get 4D folder(Database folder) returns the repository root (the parent of
    Project/) in PLATFORM syntax ("Macintosh HD:Users:…"), so the Folder
    constructor needs fk platform path: the one-argument form expects a POSIX
    path and aborts with "A valid posix path was expected". tools/ hangs
    directly off the repository root. An empty result means the fixture has
    never run on this machine.
*/
#DECLARE()->$path : Text

var $dbFolder : 4D.Folder

$dbFolder:=Folder(Get 4D folder(Database folder); fk platform path)
$path:=$dbFolder.path+"tools/ldap-fixture/run/fixture-cert.pem"

If (Not(File($path; fk posix path).exists))
	$path:=""
End if
