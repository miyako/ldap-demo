//%attributes = {"invisible":true}
/*  One search entry as a two-line block for the results area. */
#DECLARE($entry : Object)->$text : Text

var $cn; $mail : Text

If (Value type($entry.attributes.cn)=Is collection)
	If ($entry.attributes.cn.length>0)
		$cn:=$entry.attributes.cn[0]
	End if
End if
If (Value type($entry.attributes.mail)=Is collection)
	If ($entry.attributes.mail.length>0)
		$mail:=$entry.attributes.mail[0]
	End if
End if

$text:=$entry.dn+"\n"
If ($cn#"")
	$text:=$text+"    cn: "+$cn
End if
If ($mail#"")
	$text:=$text+"    mail: "+$mail
End if
$text:=$text+"\n"
