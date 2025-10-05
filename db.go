package main

import (
	"database/sql"

	_ "modernc.org/sqlite"
)


var db *sql.DB

func initDB() error {
    var err error
    db, err = sql.Open("sqlite", "./pastebin.db")
    if err != nil {
        return err
    }

    createTable := `
    CREATE TABLE IF NOT EXISTS pastes (
        id TEXT PRIMARY KEY,
        content TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );`
    _, err = db.Exec(createTable)
    if err != nil {
        return err
    }

    createUsers := `
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );`
    _, err = db.Exec(createUsers)
    return err
}
