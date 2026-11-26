//%attributes = {"invisible":true}
/*  Append one line to the operation log shown in the window.

    The log is capped so a long demo session cannot grow the form object
    without bound; the oldest lines are dropped first.
*/
#DECLARE($text : Text)

If (Value type(Form.log)#Is text)
	Form.log:=""
End if

Form.log:=Form.log+"["+Time string(Current time)+"] "+$text+"\n"

While (Length(Form.log)>8000)
	Form.log:=Substring(Form.log; Position("\n"; Form.log)+1)
End while
