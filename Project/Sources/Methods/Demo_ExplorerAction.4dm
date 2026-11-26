//%attributes = {"invisible":true}
/*  Dispatch of the Explorer window's buttons.

    Every case follows the same shape: build the connection from the form,
    call one component function, log the outcome. A failing operation never
    leaves the window broken — the instance holds configuration only, so the
    next button simply tries again.
*/
#DECLARE($name : Text)

var $ldap : cs.ldap.LDAP
var $result : Object
var $entry : Object
var $line : Text
var $scope : Text

$ldap:=cs.ldap.LDAP.new(Demo_Connection)

Case of

	: ($name="btnProbe")
		Demo_Log("probe — TLS details and RootDSE")
		$result:=$ldap.probe()
		If ($result.ok)
			Form.statusText:="Probe ok — the fixture answered over "+Form.dropUri.list[Form.dropUri.index]
			Demo_Log(Demo_CleanText($result.value))
		Else
			Form.statusText:="Probe failed — "+Demo_DescribeResult($result)
			Demo_Log(Demo_DescribeResult($result))
		End if

	: ($name="btnWhoami")
		$result:=$ldap.whoami()
		If ($result.ok)
			Form.statusText:="The server sees: "+Demo_CleanText($result.value)
			Demo_Log("whoami → "+Demo_CleanText($result.value))
		Else
			Form.statusText:="whoami failed — "+Demo_DescribeResult($result)
			Demo_Log(Demo_DescribeResult($result))
		End if

	: ($name="btnSearch")
		$scope:=Demo_Choice(Form.dropScope.list; Form.dropScope.index)
		$result:=$ldap.search(Form.base; Form.filter; \
			{scope: $scope; attributes: ["cn"; "mail"; "sn"]; \
			sizeLimit: Num(Form.sizeLimit)})
		If ($result.ok)
			Form.statusText:=String($result.entries.length)+" entries"
			Form.results:=""
			For each ($entry; $result.entries)
				Form.results:=Form.results+Demo_EntryLine($entry)
			End for each
			Demo_Log("search \""+Form.filter+"\" → "+String($result.entries.length)+" entries")
		Else
			Form.statusText:="Search failed — "+Demo_DescribeResult($result)
			Form.results:=""
			Demo_Log(Demo_DescribeResult($result))
		End if

	: ($name="btnAdd")
		$result:=$ldap.add(Form.dn; \
			{objectClass: ["top"; "person"; "organizationalPerson"; "inetOrgPerson"]; \
			cn: Demo_RdnValue(Form.dn); sn: "Demo"; \
			description: Form.value})
		Demo_Log("add "+Form.dn+" → "+Demo_DescribeResult($result))
		Form.statusText:="Add — "+Demo_DescribeResult($result)

	: ($name="btnModify")
		If (Form.attr="")
			Demo_Log("modify needs an attribute name")
		Else
			// replace, not add: the add button just wrote this very value, so
			// adding it again would only demonstrate error 20
			$result:=$ldap.modify(Form.dn; New object("replace"; \
				New object(Form.attr; Form.value+" (edited)")))
			Demo_Log("modify "+Form.dn+" ("+Form.attr+" := "+Form.value+" (edited)) → "+\
				Demo_DescribeResult($result))
			Form.statusText:="Modify — "+Demo_DescribeResult($result)
		End if

	: ($name="btnRename")
		$result:=$ldap.rename(Form.dn; Form.newRdn)
		If ($result.ok)
			// follow the rename: later compare/delete must target the new DN
			Form.dn:=Form.newRdn+Substring(Form.dn; Position(","; Form.dn))
		End if
		Demo_Log("rename → "+Demo_DescribeResult($result))
		Form.statusText:="Rename — "+Demo_DescribeResult($result)

	: ($name="btnDelete")
		$result:=$ldap.delete(Form.dn)
		Demo_Log("delete "+Form.dn+" → "+Demo_DescribeResult($result))
		Form.statusText:="Delete — "+Demo_DescribeResult($result)

	: ($name="btnCompare")
		If (Form.attr="")
			Demo_Log("compare needs an attribute name")
		Else
			$result:=$ldap.compare(Form.dn; Form.attr; Form.value)
			If ($result.ok)
				Demo_Log("compare "+Form.attr+"="+Form.value+" → "+\
					Choose($result.value; "TRUE"; "FALSE"))
				Form.statusText:="Compare — "+Choose($result.value; "TRUE"; "FALSE")
			Else
				Demo_Log("compare → "+Demo_DescribeResult($result))
				Form.statusText:="Compare — "+Demo_DescribeResult($result)
			End if
		End if

	: ($name="btnPasswd")
		$result:=$ldap.changePassword("a-brand-new-secret"; New object)
		// With a simple bind the component refuses before contacting the
		// server: the new password would also have to travel on stdin, and
		// the bind password is already using that channel.
		Demo_Log("changePassword → "+Demo_DescribeResult($result)+\
			" — policy refusal: a simple bind already pipes its own password on stdin")
		Form.statusText:="Change password — "+Demo_DescribeResult($result)

	: ($name="errUsage")
		Demo_AtlasCase("broken filter"; Formula($ldap.search(Form.base; "(cn=")))

	: ($name="errConnection")
		Demo_AtlasCase("dead port"; Formula(cs.ldap.LDAP.new(\
			New object("uri"; "ldaps://localhost:1"; \
			"caCert"; Demo_CaCertText; "connectTimeout"; 2)).whoami()))

	: ($name="errAuth")
		Demo_AtlasCase("wrong password"; Formula(cs.ldap.LDAP.new(\
			New object("uri"; Demo_Choice(New collection(\
			"ldaps://localhost:1636"; "ldap://localhost:1389"); Form.dropUri.index); \
			"caCert"; Demo_CaCertText; "bindDN"; Form.bindDN; \
			"password"; "not-the-password")).whoami()))

	: ($name="errRights")
		Demo_AtlasCase("anonymous add"; Formula(cs.ldap.LDAP.new(\
			New object("uri"; Demo_Choice(New collection(\
			"ldaps://localhost:1636"; "ldap://localhost:1389"); Form.dropUri.index); \
			"caCert"; Demo_CaCertText; "mech"; "anonymous")).add(\
			"CN=No Chance,OU=Scratch,"+Form.base; New object("cn"; "No Chance"; "sn"; "Scratch"))))

	: ($name="errExists")
		Demo_AtlasCase("entry already exists"; Formula($ldap.add(\
			"CN=Alice Anderson,OU=People,"+Form.base; \
			New object("cn"; "Alice Anderson"; "sn"; "Anderson"))))

	: ($name="errLimit")
		Demo_AtlasCase("size limit (client)"; Formula($ldap.search(Form.base; "(objectClass=*)"; \
			{scope: "sub"; attributes: ["dn"]; sizeLimit: 4})))

	: ($name="btnClear")
		Form.log:=""
		Form.atlas:=""

	: ($name="quit")
		QUIT 4D

End case
