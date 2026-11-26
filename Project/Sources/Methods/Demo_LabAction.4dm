//%attributes = {"invisible":true}
/*  Dispatch of the Lab window's buttons.

    The offline helpers return Text directly (no result object); only version()
    returns the common envelope.
*/
#DECLARE($name : Text)

var $ldap : cs.ldap.LDAP
var $result : Object
var $rdns : Collection
var $rdn : Collection
var $at : Object
var $lines : Text

$ldap:=cs.ldap.LDAP.new(New object)

Case of

	: ($name="btnVersion")
		$result:=$ldap.version()
		If ($result.ok)
			Form.versionText:="component: ldap 0.1.4\nCLI: "+$result.value
			Demo_Log("version → CLI "+$result.value)
		Else
			Form.versionText:="version() failed: "+Demo_DescribeResult($result)
			Demo_Log(Demo_DescribeResult($result))
		End if

	: ($name="btnEscape")
		Form.escapeText:="escapeFilter: "+$ldap.escapeFilter(Form.raw)+"\n"+\
			"escapeDN:     "+$ldap.escapeDN(Form.raw)
		Demo_Log("escaped \""+Form.raw+"\"")

	: ($name="btnNasty")
		Form.raw:="*)(objectClass=*))((|("
		Form.escapeText:="escapeFilter: "+$ldap.escapeFilter(Form.raw)+"\n"+\
			"escapeDN:     "+$ldap.escapeDN(Form.raw)
		Demo_Log("escaped the injection preset")

	: ($name="btnBuild")
		Form.dnText:="buildDN(\""+Form.template+"\"; {cn: \""+Form.argCn+"\"})\n→ "+\
			$ldap.buildDN(Form.template; New object("cn"; Form.argCn))
		Demo_Log("built a DN from a template")

	: ($name="btnParse")
		$rdns:=$ldap.parseDN(Form.parseDn)
		$lines:="parseDN(\""+Form.parseDn+"\")\n"
		// parseDN returns a collection of RDNs; each RDN is itself a
		// collection of {type, value} attribute pairs (multi-valued RDNs)
		For each ($rdn; $rdns)
			For each ($at; $rdn)
				$lines:=$lines+"    "+$at.type+"="+$at.value
			End for each
			$lines:=$lines+"\n"
		End for each
		Form.dnText:=$lines
		Demo_Log("parsed "+String($rdns.length)+" RDNs")

	: ($name="btnInject")
		Form.injectText:="escaped: "+$ldap.escapeFilter("*)(uid=*))((|(")
		Demo_Log("escaped the injection payload")

	: ($name="quit")
		QUIT 4D

End case
