package localcontainer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managed "github.com/xiak/matrix/api/managedservice/v1"
)

var (
	bindingName = regexp.MustCompile("^b[0-9a-f]{30}$")
	namespace   = regexp.MustCompile("^m[0-9a-f]{24}$")
	containerID = regexp.MustCompile("^[a-f0-9]{64}$")
	errConsumer = errors.New("native consumer evidence unavailable")
)

// ConsumerRuntime only addresses an owned, live container at its exact
// immutable ID. No caller-provided address, file, SQL or shell is executed.
type ConsumerRuntime struct {
	Root   string
	Images map[string]string
}

func (r ConsumerRuntime) Reconcile(ctx context.Context, c adapter.Consumer, password []byte) error {
	if !bindingName.MatchString(c.User) || !namespace.MatchString(c.Namespace) ||
		managed.ValidateInstallationID(c.InstallationID) != nil || managed.ValidateID("tenantId", c.TenantID) != nil ||
		!imageIDPattern.MatchString(r.Images[c.OfferingID]) || (!c.Revoke && !containerID.Match(password)) || (c.Revoke && len(password) != 0) {
		return errConsumer
	}
	project := ProjectName(c.TenantID, c.InstallationID)
	var service, script string
	var extra []string
	var stdin bytes.Buffer
	defer func() { clear(stdin.Bytes()) }()
	switch c.OfferingID {
	case managed.RedisOfferingID:
		service, script = "redis", redisAccess
		dir := filepath.Join(r.Root, "managed-redis", project)
		if ProtectedDirectory(dir) != nil {
			return errConsumer
		}
		key, err := ReadPrivate(filepath.Join(dir, "redis-acl-key"), 0600, 256)
		if err != nil {
			return errConsumer
		}
		stdin.Write(key)
		stdin.WriteByte('\n')
		clear(key)
		hash := sha256.Sum256(password)
		stdin.WriteString(hex.EncodeToString(hash[:]))
		stdin.WriteByte('\n')
	case managed.MySQLOfferingID:
		service, script = "mysql", mysqlAccess
	case managed.RabbitMQOfferingID:
		service, script = "rabbitmq", rabbitAccess
		// The pinned RabbitMQ 4.1 backend uses a four-byte salt followed by
		// SHA-256(salt || password). Non-interactive add_user takes the verifier,
		// never the workload's cleartext credential in its argument list.
		if !c.Revoke {
			var salt [4]byte
			if _, err := rand.Read(salt[:]); err != nil {
				return errConsumer
			}
			h := sha256.New()
			h.Write(salt[:])
			h.Write(password)
			stdin.WriteString(base64.StdEncoding.EncodeToString(h.Sum(salt[:])))
		}
		password = nil
		extra = []string{"--user", "rabbitmq", "--env", "ERL_FLAGS=+S 2:2"}
	default:
		return errConsumer
	}
	stdin.Write(password)
	stdin.WriteByte('\n')
	cmd := exec.CommandContext(ctx, "docker", "ps", "--no-trunc", "--format", "{{.ID}}",
		"--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.service="+service,
		"--filter", "label=com.xiak.matrix.managed=true",
		"--filter", "label=com.xiak.matrix.managedservice.installation="+c.InstallationID,
		"--filter", "label=com.xiak.matrix.managedservice.offering="+c.OfferingID)
	data, err := cmd.Output()
	id := strings.TrimSpace(string(data))
	if err != nil || !containerID.MatchString(id) {
		return errConsumer
	}
	image, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Image}}", id).Output()
	if err != nil || strings.TrimSpace(string(image)) != r.Images[c.OfferingID] {
		return errConsumer
	}
	action := "grant"
	if c.Revoke {
		action = "revoke"
	}
	args := append([]string{"exec", "-i"}, extra...)
	args = append(args, id, "sh", "-eu", "-c", script, "consumer", c.User, c.Namespace, action)
	op := exec.CommandContext(ctx, "docker", args...)
	op.Stdin = bytes.NewReader(stdin.Bytes())
	// Suppress native output including errors. Only a closed success status
	// crosses the adapter boundary.
	if op.Run() != nil {
		return errConsumer
	}
	return nil
}

const redisAccess = `
IFS= read -r REDISCLI_AUTH
export REDISCLI_AUTH
IFS= read -r hash
IFS= read -r password
acl() { redis-cli -e --raw --user matrix_acl ACL "$@"; }
if [ "$3" = revoke ]; then
  acl DELUSER "$1"
else
  acl SETUSER "$1" reset on "#$hash" "~$2:*" -@all +ping +get +set +del +incr +expire +ttl
  test "$(REDISCLI_AUTH="$password" redis-cli -e --user "$1" --raw PING)" = PONG
fi
test "$(acl SAVE)" = OK
`

const mysqlAccess = `
IFS= read -r password
export MYSQL_PWD="$(cat /run/secrets/mysql-root-password)"
sql() { mysql --protocol=socket -u root --batch --skip-column-names; }
if [ "$3" = revoke ]; then
  echo "DROP USER IF EXISTS '$1'@'%';" | sql
  # DROP USER alone leaves existing sessions usable.
  sessions=$(echo "SELECT ID FROM information_schema.processlist WHERE USER='$1';" | sql)
  for session in $sessions; do
    echo "KILL CONNECTION $session;" | sql || true
  done
  test "$(echo "SELECT COUNT(*) FROM information_schema.processlist WHERE USER='$1';" | sql)" = 0
else
  sql <<SQL
CREATE DATABASE IF NOT EXISTS $2;
CREATE USER IF NOT EXISTS '$1'@'%' IDENTIFIED BY '$password';
ALTER USER '$1'@'%' IDENTIFIED BY '$password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE ON $2.* TO '$1'@'%';
SQL
  MYSQL_PWD="$password" mysql --protocol=tcp -h127.0.0.1 -u "$1" "$2" -e 'SELECT 1'
fi
`

const rabbitAccess = `
IFS= read -r verifier
ctl() { rabbitmqctl --quiet "$@"; }
users=$(ctl list_users)
if printf '%s\n' "$users" | grep -q "^$1[[:space:]]"; then
  ctl delete_user "$1"
fi
if [ "$3" = grant ]; then
  ctl add_user "$1" "$verifier" --pre-hashed-password
  ctl set_permissions -p matrix "$1" "^$2[.]" "^$2[.]" "^$2[.]"
  permissions=$(ctl list_user_permissions "$1")
  printf '%s\n' "$permissions" | grep -q "^matrix[[:space:]]"
else
  users=$(ctl list_users)
  if printf '%s\n' "$users" | grep -q "^$1[[:space:]]"; then exit 1; fi
fi
`
