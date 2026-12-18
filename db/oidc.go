package db

import (
	"database/sql"
	"errors"
)

// EnsureOIDCUser binds an immutable issuer/subject pair. Only an operator's
// explicit mapping may reuse an existing local or QTS account.
func EnsureOIDCUser(issuer, subject, username, link string, admin bool) (*User, error) {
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
			result, err := tx.Exec("INSERT INTO users(username,display_name,password_hash,is_admin) VALUES(?,?,'!',?)", username, username, false)
			if err != nil {
				return nil, err
			}
			u.ID, err = result.LastInsertId()
			if err != nil {
				return nil, err
			}
			u.Username, u.DisplayName, u.IsAdmin = username, username, admin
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
	// Keep the original account's role intact if the operator switches back.
	u.IsAdmin = admin
	return &u, tx.Commit()
}

func OIDCSubject(userID int64, issuer string) (string, error) {
	var subject string
	err := DB.QueryRow("SELECT subject FROM oidc_users WHERE user_id=? AND issuer=?", userID, issuer).Scan(&subject)
	return subject, err
}
