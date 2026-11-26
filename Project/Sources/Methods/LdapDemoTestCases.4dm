//%attributes = {"invisible":true}
/*  The smoke test cases, run in order against the live fixture.

    Every case appends {name, ok, detail} to $report.cases and flips
    $report.success on the first failure — but keeps running, so one broken
    case never hides the state of the others.
*/
#DECLARE($input : Object; $report : Object)

var $ldap; $anonymous; $broken : cs.ldap.LDAP
var $result : Object
var $entry : Object
var $connection : Object
var $dn; $text : Text
var $ok : Boolean

// ---- shared connection -----------------------------------------------------

$connection:=New object
$connection.uri:=$input.uri
$connection.caCert:=$input.caCert
$connection.bindDN:=$input.bindDN
$connection.password:=$input.password
$ldap:=cs.ldap.LDAP.new($connection)

$anonymous:=cs.ldap.LDAP.new(New object("uri"; $input.uri; \
	"caCert"; $input.caCert; "mech"; "anonymous"))

$broken:=cs.ldap.LDAP.new(New object("uri"; "ldaps://localhost:1"; \
	"caCert"; $input.caCert; "connectTimeout"; 2))


// ---- offline helpers -------------------------------------------------------
$result:=cs.ldap.LDAP.new(New object).version()
LdapDemoCheck($report; "version reports the CLI"; \
	$result.ok & ($result.value#""); \
	"got: "+JSON Stringify($result))

LdapDemoCheck($report; "escapeFilter escapes specials"; \
	(cs.ldap.LDAP.new(New object).escapeFilter("a*(b)")="a\\2a\\28b\\29"); \
	"got: "+cs.ldap.LDAP.new(New object).escapeFilter("a*(b)"))

$text:=cs.ldap.LDAP.new(New object).buildDN("CN={cn},OU=Users,DC=corp"; \
	New object("cn"; "Smith, John"))
LdapDemoCheck($report; "buildDN escapes the RDN value"; \
	($text="CN=Smith\\, John,OU=Users,DC=corp"); "got: "+$text)

$rdns:=cs.ldap.LDAP.new(New object).parseDN("CN=Smith\\, John,OU=Users,DC=corp")
LdapDemoCheck($report; "parseDN returns three RDNs"; \
	(Value type($rdns)=Is collection) & ($rdns.length=3) \
	& (Value type($rdns[0])=Is collection) & ($rdns[0].length=1) \
	& ($rdns[0][0].type="CN") & ($rdns[0][0].value="Smith, John"); \
	"got: "+JSON Stringify($rdns))


// ---- live searches ---------------------------------------------------------
$result:=$ldap.search($input.base; "(cn=Alice*)"; \
	{scope: "sub"; attributes: ["cn"; "mail"]})
$ok:=False
If ($result.ok)
	If ($result.entries.length=1)
		$entry:=$result.entries[0]
		$ok:=($entry.dn=("CN=Alice Anderson,OU=People,"+$input.base)) \
			& ($entry.attributes.mail[0]="alice@demo.example")
	End if
End if
LdapDemoCheck($report; "search finds Alice with her mail"; $ok; \
	Demo_DescribeResult($result))

$result:=$ldap.whoami()
LdapDemoCheck($report; "whoami returns the bound identity"; \
	$result.ok & (Position("CN=Demo Admin"; $result.value)>0); \
	Demo_DescribeResult($result))

// a client-side size limit below the match count must surface as resultCode
// 4; the component returns no partial entries for a failed search
$result:=$ldap.search($input.base; "(objectClass=inetOrgPerson)"; \
	{scope: "sub"; attributes: ["dn"]; sizeLimit: 4})
LdapDemoCheck($report; "size limit surfaces as resultCode 4"; \
	(Not($result.ok)) & ($result.error.code="ldap") \
	& ($result.error.resultCode=4); \
	Demo_DescribeResult($result))

// ---- write round trip ------------------------------------------------------
$dn:="CN=Smoke Test,OU=Scratch,"+$input.base
$result:=$ldap.add($dn; New object(\
	"objectClass"; ["top"; "person"; "organizationalPerson"; "inetOrgPerson"]; \
	"cn"; "Smoke Test"; "sn"; "Test"; "description"; "added by the smoke test"))
LdapDemoCheck($report; "add a scratch entry"; $result.ok; Demo_DescribeResult($result))

$result:=$ldap.compare($dn; "sn"; "Test")
LdapDemoCheck($report; "compare true"; $result.ok & ($result.value=True); \
	Demo_DescribeResult($result))

$result:=$ldap.compare($dn; "sn"; "Nobody")
LdapDemoCheck($report; "compare false"; $result.ok & ($result.value=False); \
	Demo_DescribeResult($result))

$result:=$ldap.modify($dn; New object("add"; New object("description"; "modified")))
LdapDemoCheck($report; "modify adds a value"; $result.ok; Demo_DescribeResult($result))

$result:=$ldap.rename($dn; "CN=Smoke Renamed")
LdapDemoCheck($report; "rename the scratch entry"; $result.ok; Demo_DescribeResult($result))

$result:=$ldap.delete("CN=Smoke Renamed,OU=Scratch,"+$input.base)
LdapDemoCheck($report; "delete the scratch entry"; $result.ok; Demo_DescribeResult($result))

// ---- failure atlas ---------------------------------------------------------
$result:=$ldap.add("CN=Alice Anderson,OU=People,"+$input.base; \
	New object("cn"; "Alice Anderson"; "sn"; "Anderson"))
LdapDemoCheck($report; "existing entry classifies as ldap/68"; \
	(Not($result.ok)) & ($result.error.code="ldap") & ($result.error.resultCode=68); \
	Demo_DescribeResult($result))

$result:=$anonymous.add("CN=No Chance,OU=Scratch,"+$input.base; \
	New object("cn"; "No Chance"; "sn"; "Scratch"))
LdapDemoCheck($report; "anonymous write classifies as ldap/50"; \
	(Not($result.ok)) & ($result.error.code="ldap") & ($result.error.resultCode=50); \
	Demo_DescribeResult($result))

// a failed simple bind is classified at the CLI layer, not as an LDAP result
$result:=cs.ldap.LDAP.new(New object("uri"; $input.uri; "caCert"; $input.caCert; \
	"bindDN"; $input.bindDN; "password"; "not-the-password")).whoami()
LdapDemoCheck($report; "wrong password classifies as authentication"; \
	(Not($result.ok)) & ($result.error.code="authentication"); Demo_DescribeResult($result))

$result:=$broken.whoami()
LdapDemoCheck($report; "dead port classifies as connection"; \
	(Not($result.ok)) & ($result.error.code="connection"); Demo_DescribeResult($result))

$result:=$ldap.search($input.base; "(cn=")
LdapDemoCheck($report; "broken filter classifies as usage"; \
	(Not($result.ok)) & ($result.error.code="usage"); Demo_DescribeResult($result))

// the component refuses a second stdin user before any packet is sent
$result:=$ldap.changePassword("a-brand-new-secret"; New object)
LdapDemoCheck($report; "password change refused by component policy"; \
	(Not($result.ok)) & ($result.error.code="unsupported"); Demo_DescribeResult($result))
