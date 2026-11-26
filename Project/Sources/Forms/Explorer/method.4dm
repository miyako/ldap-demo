//%attributes = {"invisible":true}
/*  Explorer window.

    One form method, no object methods: buttons are identified by their object
    name and dispatched through Demo_ExplorerAction, which keeps the demo's
    whole behaviour in one readable method.
*/
#DECLARE()
var $name : Text

Case of
	: (Form event code=On Load)
		Demo_ExplorerInit

	: (Form event code=On Unload)
		// Nothing to release: an LDAP instance holds configuration only.

	: (Form event code=On Clicked)
		$name:=String(FORM Event.objectName)
		If ($name#"")
			Demo_ExplorerAction($name)
		End if
End case
