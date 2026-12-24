package friends

// Usernames are 3 to 20 of a-z, 0-9 and _, starting with a letter.
const (
	minUsername = 3
	maxUsername = 20
)

// reserved names could pass for the people who run a server, or for a value
// that means nobody.
var reserved = map[string]bool{
	"about": true, "abuse": true, "account": true, "admin": true, "administrator": true, "admins": true,
	"all": true, "anonymous": true, "api": true, "cloud": true, "deleted": true, "everyone": true,
	"friend": true, "friends": true, "help": true, "helpdesk": true, "here": true, "info": true,
	"invite": true, "koda": true, "koda_app": true, "koda_cloud": true, "koda_official": true,
	"koda_support": true, "koda_team": true, "kodaapp": true, "kodacloud": true, "kodaofficial": true,
	"kodasupport": true, "kodateam": true, "mod": true, "moderation": true, "moderator": true,
	"moderators": true, "mods": true, "nil": true, "nobody": true, "none": true, "null": true,
	"official": true, "operator": true, "owner": true, "postmaster": true, "privacy": true, "root": true,
	"security": true, "server": true, "service": true, "settings": true, "staff": true, "status": true,
	"support": true, "sysadmin": true, "system": true, "team": true, "undefined": true, "unknown": true,
	"user": true, "username": true, "verified": true, "webmaster": true, "you": true,
}

// ValidUsername reports whether a name follows the rule, reserved or not.
func ValidUsername(name string) bool {
	if len(name) < minUsername || len(name) > maxUsername || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, c := range []byte(name) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// Reserved reports whether no account can take a name.
func Reserved(name string) bool { return reserved[name] }
