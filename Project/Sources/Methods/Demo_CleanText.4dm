//%attributes = {"invisible":true}
/*  Strip control characters (the LDAP Who Am I? value arrives prefixed with
    U+0004) so the log and status line stay readable. Line breaks and tabs are
    kept — the probe report is formatted with them.
*/
#DECLARE($text : Text)->$clean : Text

var $i : Integer
var $code : Integer
var $ch : Text

$clean:=""
For ($i; 1; Length($text))
	$ch:=Substring($text; $i; 1)
	$code:=Character code($ch)
	If ($code>31) | ($code=9) | ($code=10) | ($code=13)
		$clean:=$clean+$ch
	End if
End for
