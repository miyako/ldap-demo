//%attributes = {"invisible":true}
/*  Map a drop-down index onto its value; out-of-range selects the first. */
#DECLARE($values : Collection; $index : Integer)->$selected : Text

If ($index>=0) & ($index<$values.length)
	$selected:=$values[$index]
Else
	$selected:=$values[0]
End if
