package main

import (
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

var jwtSecret = []byte("dev-secret-change-me")

type claims struct {
    Username string `json:"username"`
    jwt.RegisteredClaims
}

var tmplIndex *template.Template
var tmplPaste *template.Template
var tmplAuth *template.Template

func hashPassword(password string) (string, error) {
    bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
    return string(bytes), err
}

func checkPasswordHash(password, hash string) bool {
    return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func generateJWT(username string) (string, error) {
    c := &claims{
        Username: username,
        RegisteredClaims: jwt.RegisteredClaims{
            ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
            IssuedAt:  jwt.NewNumericDate(time.Now()),
        },
    }
    token := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
    return token.SignedString(jwtSecret)
}

func parseJWT(tokenString string) (*claims, error) {
    token, err := jwt.ParseWithClaims(tokenString, &claims{}, func(token *jwt.Token) (interface{}, error) {
        return jwtSecret, nil
    })
    if err != nil {
        return nil, err
    }
    if c, ok := token.Claims.(*claims); ok && token.Valid {
        return c, nil
    }
    return nil, fmt.Errorf("invalid token")
}

func requireAuth(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        auth := r.Header.Get("Authorization")
        var token string
        if strings.HasPrefix(auth, "Bearer ") {
            token = strings.TrimPrefix(auth, "Bearer ")
        } else {
            if c, err := r.Cookie("jwt"); err == nil {
                token = c.Value
            }
        }
        if token == "" {
            http.Error(w, "missing bearer token", http.StatusUnauthorized)
            return
        }
        _, err := parseJWT(token)
        if err != nil {
            http.Error(w, "invalid token", http.StatusUnauthorized)
            return
        }
        next(w, r)
    }
}

func handleCreatePaste(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }

    content := r.FormValue("content")
    if content == "" {
        http.Error(w, "empty paste", http.StatusBadRequest)
        return
    }

    id := uuid.New().String()[:8] // short unique id

    _, err := db.Exec("INSERT INTO pastes (id, content) VALUES (?, ?)", id, content)
    if err != nil {
        http.Error(w, "db error", http.StatusInternalServerError)
        return
    }

    fmt.Fprintf(w, "your paste url: http://localhost:8080/paste/%s\n", id)
}

func handleGetPaste(w http.ResponseWriter, r *http.Request) {
    parts := strings.Split(r.URL.Path, "/")
    if len(parts) < 3 {
        http.Error(w, "invalid url", http.StatusBadRequest)
        return
    }

     id := parts[2]
    var content string

    err := db.QueryRow("SELECT content FROM pastes WHERE id = ?", id).Scan(&content)
    if err == sql.ErrNoRows {
        http.Error(w, "paste not found", http.StatusNotFound)
        return
    } else if err != nil {
        http.Error(w, "db error", http.StatusInternalServerError)
        return
    }

    accept := r.Header.Get("Accept")
    if strings.Contains(accept, "text/html") || accept == "" {
        w.Header().Set("Content-Type", "text/html; charset=utf-8")
        data := struct{
            ID      string
            Content string
        }{ID: id, Content: content}
        if err := tmplPaste.Execute(w, data); err != nil {
            http.Error(w, "template error", http.StatusInternalServerError)
        }
        return
    }
    fmt.Fprintf(w, "paste %s:\n\n%s\n", id, content)
}

// minimal user storage using the existing db
func registerHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }
    username := r.FormValue("username")
    password := r.FormValue("password")
    if username == "" || password == "" {
        http.Error(w, "username and password required", http.StatusBadRequest)
        return
    }
    hashed, err := hashPassword(password)
    if err != nil {
        http.Error(w, "hash error", http.StatusInternalServerError)
        return
    }
    _, err = db.Exec("INSERT INTO users (username, password_hash) VALUES (?, ?)", username, hashed)
    if err != nil {
        http.Error(w, "user create error", http.StatusBadRequest)
        return
    }
    if r.Header.Get("HX-Request") != "" {
        w.WriteHeader(http.StatusCreated)
        fmt.Fprintln(w, "registered")
        return
    }
    http.Redirect(w, r, "/auth?registered=1", http.StatusSeeOther)
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }
    username := r.FormValue("username")
    password := r.FormValue("password")
    if username == "" || password == "" {
        http.Error(w, "username and password required", http.StatusBadRequest)
        return
    }
    var hash string
    err := db.QueryRow("SELECT password_hash FROM users WHERE username = ?", username).Scan(&hash)
    if err == sql.ErrNoRows {
        http.Error(w, "invalid credentials", http.StatusUnauthorized)
        return
    } else if err != nil {
        http.Error(w, "db error", http.StatusInternalServerError)
        return
    }
    if !checkPasswordHash(password, hash) {
        http.Error(w, "invalid credentials", http.StatusUnauthorized)
        return
    }
    token, err := generateJWT(username)
    if err != nil {
        http.Error(w, "token error", http.StatusInternalServerError)
        return
    }
    http.SetCookie(w, &http.Cookie{
        Name:     "jwt",
        Value:    token,
        Path:     "/",
        HttpOnly: true,
        SameSite: http.SameSiteLaxMode,
    })
    if r.Header.Get("HX-Request") != "" {
        w.Header().Set("Content-Type", "text/plain; charset=utf-8")
        fmt.Fprintln(w, "logged in")
        return
    }
    http.Redirect(w, r, "/", http.StatusSeeOther)
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
    if r.URL.Path != "/" {
        http.NotFound(w, r)
        return
    }
    if err := tmplIndex.Execute(w, nil); err != nil {
        http.Error(w, "template error", http.StatusInternalServerError)
        return
    }
}

func authPageHandler(w http.ResponseWriter, r *http.Request) {
    if r.URL.Path != "/auth" {
        http.NotFound(w, r)
        return
    }
    if err := tmplAuth.Execute(w, nil); err != nil {
        http.Error(w, "template error", http.StatusInternalServerError)
        return
    }
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
    http.SetCookie(w, &http.Cookie{
        Name:     "jwt",
        Value:    "",
        Path:     "/",
        MaxAge:   -1,
        HttpOnly: true,
        SameSite: http.SameSiteLaxMode,
    })
    http.Redirect(w, r, "/auth", http.StatusSeeOther)
}

func main() {
    if err := initDB(); err != nil {
        panic(err)
    }

    tmplIndex = template.Must(template.ParseFiles("templates/index.html"))
    tmplPaste = template.Must(template.ParseFiles("templates/paste.html"))
    tmplAuth = template.Must(template.ParseFiles("templates/auth.html"))

    http.HandleFunc("/", indexHandler)
    http.HandleFunc("/auth", authPageHandler)
    http.HandleFunc("/auth/register", registerHandler)
    http.HandleFunc("/auth/login", loginHandler)
    http.HandleFunc("/auth/logout", logoutHandler)

    http.HandleFunc("/paste", requireAuth(handleCreatePaste))
    http.HandleFunc("/paste/", handleGetPaste) // note the trailing slash for dynamic id

    fmt.Println("server running on http://localhost:8080")

    err := http.ListenAndServe(":8080", nil)
    if err != nil {
        panic(err)
    }
}