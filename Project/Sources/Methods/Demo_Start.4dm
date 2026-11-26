/*  Opens the demo. No parameters: start-up entry point. With a parameter:
	called through CALL WORKER to actually open the window (4dstartup). */
#DECLARE($params : Object)

var $title : Text
var $window : Integer

$title:=Demo_WindowTitle

If (Count parameters=0)

	// already open? bring it to the front instead of opening a duplicate
	ARRAY LONGINT($windows; 0)
	WINDOW LIST($windows)
	var $i : Integer
	For ($i; 1; Size of array($windows))
		$window:=$windows{$i}
		If (Window process($window)=1) & (Get window title($window)=$title)
			var $left; $top; $right; $bottom : Integer
			GET WINDOW RECT($left; $top; $right; $bottom; $window)
			CALL FORM($window; Formula(SET WINDOW RECT($left; $top; $right; $bottom; $window)))
			return
		End if
	End for

	CALL WORKER(1; Current method name; {})

Else

	SET MENU BAR(1)
	$window:=Open form window("Explorer"; Plain form window; Horizontally centered; Vertically centered)
	SET WINDOW TITLE($title; $window)
	DIALOG("Explorer"; $params; *)

End if
