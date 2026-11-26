//%attributes = {"invisible":true}
/*  Lab window: same one-method dispatch pattern as the Explorer. */
#DECLARE()
var $name : Text

Case of
	: (Form event code=On Load)
		Demo_LabInit

	: (Form event code=On Clicked)
		$name:=String(FORM Event.objectName)
		If ($name#"")
			Demo_LabAction($name)
		End if
End case
