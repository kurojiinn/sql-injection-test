package main

import (
	"database/sql"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
	_ "github.com/lib/pq"
)

// Глобальная переменная для подключения к БД
var db *sql.DB

// --- Структуры для данных ---

type UserData struct {
	Username string
	Role     string
}

// --- ИНИЦИАЛИЗАЦИЯ (DB и Сервер) ---

func main() {
	// 1. Подключение к БД
	connStr := "user=user password=password123 dbname=app_db sslmode=disable"
	var err error
	db, err = sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal("Ошибка подключения к базе данных:", err)
	}
	defer db.Close()

	if err = db.Ping(); err != nil {
		log.Fatal("Не удалось выполнить Ping к БД:", err)
	}
	fmt.Println("Успешное подключение к PostgreSQL!")

	// 2. Инициализация таблицы и данных
	initDB()

	// 3. Настройка роутера и сервера
	r := mux.NewRouter()
	r.HandleFunc("/", showLoginForm).Methods("GET")
	r.HandleFunc("/login", secureLogin).Methods("POST")
	r.HandleFunc("/profile", checkSession).Methods("GET")
	r.HandleFunc("/admin", secureAdminPanel).Methods("GET") // Используем защищенную панель

	// Эндпоинты для демонстрации CSRF-атаки:
	r.HandleFunc("/delete-account", vulnerableDeleteAccount).Methods("GET") // УЯЗВИМОСТЬ CSRF

	fmt.Println("Сервер запущен на http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", r))
}

func initDB() {
	createTableSQL := `
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user'
    );`
	if _, err := db.Exec(createTableSQL); err != nil {
		log.Fatal("Ошибка создания таблицы:", err)
	}

	// Используем защищенный запрос для вставки
	insertSQL := `INSERT INTO users (username, password, role) VALUES ($1, $2, $3) ON CONFLICT (username) DO NOTHING;`

	// Учетная запись Администратора
	db.Exec(insertSQL, "admin", "super_secret_password", "admin")
	// Учетная запись Обычного Пользователя
	db.Exec(insertSQL, "user_a", "password123", "user")

	fmt.Println("Таблица users создана и наполнена данными.")
}

// --- ОБРАБОТЧИКИ АУТЕНТИФИКАЦИИ И СЕССИЙ ---

func showLoginForm(w http.ResponseWriter, r *http.Request) {
	tmpl, _ := template.ParseFiles("templates/login.html")
	tmpl.Execute(w, nil)
}

// secureLogin -- ЗАЩИЩЕННЫЙ ОБРАБОТЧИК ЛОГИНА (от SQLi)
func secureLogin(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	username := r.FormValue("username")
	password := r.FormValue("password")

	// ЗАЩИТА: Используем параметризованные запросы ($1, $2)
	query := "SELECT username, role FROM users WHERE username = $1 AND password = $2;"

	var foundUsername string
	var foundRole string
	err := db.QueryRow(query, username, password).Scan(&foundUsername, &foundRole)

	tmpl, _ := template.ParseFiles("templates/login.html")
	data := struct {
		Message string
	}{
		Message: "Вход не выполнен. Проверьте данные.",
	}

	if err == nil {
		// --- ЛОГИКА СЕССИИ ---
		// Токен теперь содержит роль: "username:role"
		sessionToken := fmt.Sprintf("%s:%s", foundUsername, foundRole)

		http.SetCookie(w, &http.Cookie{
			Name:     "session_id",
			Value:    sessionToken,
			HttpOnly: false, // Оставляем false для демонстрации XSS (позже)
			Secure:   false, // Оставляем false для демонстрации MITM (позже)
			Path:     "/",
		})
		// ----------------------

		data.Message = fmt.Sprintf("✅ Успешный вход! Вы вошли как: %s (%s).", foundUsername, foundRole)
	} else if err == sql.ErrNoRows {
		data.Message = "❌ Вход не выполнен. Неверное имя или пароль."
	} else {
		log.Printf("SQL ошибка: %v", err)
		data.Message = "⚠️ Ошибка сервера при входе."
	}

	tmpl.Execute(w, data)
}

func checkSession(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_id")

	if err != nil {
		http.Error(w, "❌ Доступ запрещен. Сессионный токен не найден.", http.StatusUnauthorized)
		return
	}

	tokenParts := strings.Split(cookie.Value, ":")
	if len(tokenParts) != 2 {
		http.Error(w, "Неверный формат сессионного токена.", http.StatusForbidden)
		return
	}

	fmt.Fprintf(w, "✅ Успешно! Вы авторизованы. Ваш токен: %s", cookie.Value)
}

// --- ОБРАБОТЧИК КОНТРОЛЯ ДОСТУПА (ЗАЩИЩЕННЫЙ) ---

func secureAdminPanel(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_id")
	if err != nil {
		http.Error(w, "❌ Доступ запрещен. Вы не вошли в систему.", http.StatusUnauthorized)
		return
	}

	tokenParts := strings.Split(cookie.Value, ":")
	if len(tokenParts) != 2 {
		http.Error(w, "Неверный формат сессионного токена.", http.StatusForbidden)
		return
	}

	userRole := tokenParts[1]
	// САМЫЙ ВАЖНЫЙ ШАГ: ПРОВЕРКА РОЛИ
	if userRole != "admin" {
		http.Error(w, "🛑 Вам не хватает прав (требуется 'admin') для доступа к этой странице.", http.StatusForbidden)
		return
	}

	tmpl, _ := template.ParseFiles("templates/admin.html")
	data := UserData{
		Username: tokenParts[0],
		Role:     userRole,
	}
	tmpl.Execute(w, data)
}

// --- ОБРАБОТЧИК CSRF (УЯЗВИМЫЙ) ---

// vulnerableDeleteAccount -- УЯЗВИМОСТЬ: Использует GET-запрос для действия и НЕ ПРОВЕРЯЕТ CSRF-токен/Origin
func vulnerableDeleteAccount(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_id")

	if err != nil {
		http.Error(w, "❌ Для удаления нужно быть авторизованным.", http.StatusUnauthorized)
		return
	}

	// В реальном приложении здесь бы выполнился SQL-запрос DELETE,
	// но мы просто имитируем успешное выполнение опасного действия.

	// Имитация извлечения имени пользователя из куки
	tokenParts := strings.Split(cookie.Value, ":")
	username := "НЕИЗВЕСТЕН"
	if len(tokenParts) == 2 {
		username = tokenParts[0]
	}

	// !!! УЯЗВИМОСТЬ: Если запрос пришел с сайта хакера (CSRF), он будет выполнен!

	fmt.Fprintf(w, "✅ Успешно! Аккаунт пользователя '%s' БЫЛ УДАЛЕН. Это опасное действие, выполненное через GET-запрос!", username)
}
