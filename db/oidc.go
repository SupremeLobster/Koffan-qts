package db

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
)

// OIDCFallbackUsername must match the original generated handles for upgrades.
func OIDCFallbackUsername(subject string) string {
	return fmt.Sprintf("user-%.16x", sha256.Sum256([]byte(subject)))
}

// EnsureOIDCUser binds an immutable issuer/subject pair. Only an operator's
// explicit mapping may reuse an existing local or QTS account.
func EnsureOIDCUser(issuer, subject, username, display, link string, admin bool) (*User, error) {
	tx, err := DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var u User
	err = tx.QueryRow(`SELECT u.id,u.username,u.display_name,u.is_admin FROM oidc_users o JOIN users u ON u.id=o.user_id WHERE o.issuer=? AND o.subject=?`, issuer, subject).Scan(&u.ID, &u.Username, &u.DisplayName, &u.IsAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		if link != "" {
			err = tx.QueryRow("SELECT id,username,display_name,is_admin FROM users WHERE username=? COLLATE BINARY", link).Scan(&u.ID, &u.Username, &u.DisplayName, &u.IsAdmin)
			if err != nil {
				return nil, err
			}
		} else {
			result, err := tx.Exec("INSERT INTO users(username,display_name,password_hash,is_admin) VALUES(?,?,'!',?)", username, display, false)
			if err != nil {
				return nil, err
			}
			u.ID, err = result.LastInsertId()
			if err != nil {
				return nil, err
			}
			u.Username, u.DisplayName, u.IsAdmin = username, display, admin
			result, err = tx.Exec("INSERT INTO workspaces(name,icon) VALUES(?,?)", username, DefaultWorkspaceIcon)
			if err != nil {
				return nil, err
			}
			workspace, err := result.LastInsertId()
			if err != nil {
				return nil, err
			}
			if _, err = tx.Exec("INSERT INTO workspace_members(workspace_id,user_id,role) VALUES(?,?,?)", workspace, u.ID, RoleOwner); err != nil {
				return nil, err
			}
		}
		if _, err = tx.Exec("INSERT INTO oidc_users(issuer,subject,user_id) VALUES(?,?,?)", issuer, subject, u.ID); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if link != "" && u.Username != link {
		return nil, errors.New("OIDC account already linked elsewhere")
	}
	// Only repair automatically generated handles. Preserve explicit mappings,
	// custom names and all memberships. A collision never transfers ownership.
	if link == "" && u.Username == OIDCFallbackUsername(subject) && username != u.Username {
		result, err := tx.Exec(`UPDATE users SET username=?,display_name=CASE WHEN display_name=username THEN ? ELSE display_name END
   WHERE id=? AND NOT EXISTS (SELECT 1 FROM users WHERE username=?)
   AND NOT EXISTS (SELECT 1 FROM qnap_users WHERE user_id=?)`, username, display, u.ID, username, u.ID)
		if err != nil {
			return nil, err
		}
		if n, err := result.RowsAffected(); err != nil {
			return nil, err
		} else if n == 1 {
			if _, err := tx.Exec(`UPDATE workspaces SET name=? WHERE name=? AND id IN
    (SELECT workspace_id FROM workspace_members WHERE user_id=? AND role=?)`, username, u.Username, u.ID, RoleOwner); err != nil {
				return nil, err
			}
			if u.DisplayName == u.Username {
				u.DisplayName = display
			}
			u.Username = username
		}
	} else if link == "" && u.Username == username && u.DisplayName == u.Username && display != username {
		if _, err := tx.Exec("UPDATE users SET display_name=? WHERE id=?", display, u.ID); err != nil {
			return nil, err
		}
		u.DisplayName = display
	}
	// Keep the original account's role intact if the operator switches back.
	u.IsAdmin = admin
	return &u, tx.Commit()
}

func OIDCSubject(userID int64, issuer string) (string, error) {
	var subject string
	err := DB.QueryRow("SELECT subject FROM oidc_users WHERE user_id=? AND issuer=?", userID, issuer).Scan(&subject)
	return subject, err
}

func CreateOIDCSession(id string, expiresAt, userID, workspaceID int64, providerSID string) error {
	_, err := DB.Exec(`INSERT INTO sessions (id, expires_at, user_id, workspace_id, oidc_sid)
		VALUES (?, ?, ?, ?, ?)`, id, expiresAt, userID, workspaceID, providerSID)
	return err
}

// Record delivery and revoke matching sessions atomically. A retry must never
// revoke a new login, even after a restart or for a subject-wide notification.
func LogoutOIDCSessions(prefix, issuer, subject, sid, jti string, now, expires int64) (map[string]bool, error) {
	tx, err := DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM oidc_logouts WHERE expires_at <= ?", now); err != nil {
		return nil, err
	}
	result, err := tx.Exec("INSERT INTO oidc_logouts VALUES (?, ?, ?) ON CONFLICT DO NOTHING", prefix, jti, expires)
	if err != nil {
		return nil, err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return nil, err
	}
	rows, err := tx.Query(`DELETE FROM sessions WHERE id GLOB ? AND (? = '' OR oidc_sid = ?)
		AND user_id IN (SELECT user_id FROM oidc_users WHERE issuer = ? AND (? = '' OR subject = ?))
		RETURNING id`, prefix+"*", sid, sid, issuer, subject, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, tx.Commit()
}
