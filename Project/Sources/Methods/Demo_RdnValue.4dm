//%attributes = {"invisible":true}
/*  The first RDN value of a DN, used as the default cn when adding.

    "CN=Temp Person,OU=…" → "Temp Person". Falls back to the whole DN when no
    comma is present, which keeps single-RDN scratch DNs working.
*/
#DECLARE($dn : Text)->$value : Text

var $rdn : Text

If (Position(","; $dn)>0)
	$rdn:=Substring($dn; 1; Position(","; $dn)-1)
Else
	$rdn:=$dn
End if

If (Position("="; $rdn)>0)
	$value:=Substring($rdn; Position("="; $rdn)+1)
Else
	$value:=$rdn
End if
