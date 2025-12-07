package main

import (
	"database/sql"
	"fmt"
	"html/template"
	"log"
	"net/http"

	"github.com/gorilla/mux"
	_ "github.com/lib/pq" // Импорт драйвера PostgreSQL
)

// Глобальная переменная для подключения к БД
var db *sql.DB

func main() {
	// 1. Подключение к БД
	connStr := "user=user password=password123 dbname=app_db sslmode=disable"
	var err error
	db, err = sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal("Ошибка подключения к базе данных:", err)
	}
	defer db.Close()

	// Проверка соединения
	err = db.Ping()
	if err != nil {
		log.Fatal("Не удалось выполнить Ping к БД:", err)
	}
	fmt.Println("Успешное подключение к PostgreSQL!")

	// 2. Инициализация таблицы и данных
	initDB()

	// 3. Настройка роутера и сервера
	r := mux.NewRouter()
	r.HandleFunc("/", showLoginForm).Methods("GET")
	r.HandleFunc("/login", vulnerableLogin).Methods("POST")

	fmt.Println("Сервер запущен на http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", r))
}

// initDB создает таблицу users и добавляет тестовые данные
func initDB() {
	// SQL-запрос для создания таблицы
	createTableSQL := `
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    );`
	_, err := db.Exec(createTableSQL)
	if err != nil {
		log.Fatal("Ошибка создания таблицы:", err)
	}

	// Добавление тестовых данных
	users := map[string]string{
		"admin":  "super_secret_password", // Наша цель для взлома
		"user_a": "password123",
	}

	// Используем ЗАЩИЩЕННЫЙ запрос для вставки, чтобы не ломать данные
	for username, password := range users {
		insertSQL := `INSERT INTO users (username, password) VALUES ($1, $2) ON CONFLICT (username) DO NOTHING;`
		_, err := db.Exec(insertSQL, username, password)
		if err != nil {
			// Логируем, но не останавливаемся, если конфликт
			log.Printf("Не удалось добавить пользователя %s: %v", username, err)
		}
	}
	fmt.Println("Таблица users создана и наполнена данными.")
}

// showLoginForm отображает HTML-форму
func showLoginForm(w http.ResponseWriter, r *http.Request) {
	tmpl, _ := template.ParseFiles("templates/login.html")
	tmpl.Execute(w, nil)
}

// vulnerableLogin -- УЯЗВИМЫЙ ОБРАБОТЧИК ЛОГИНА
func vulnerableLogin(w http.ResponseWriter, r *http.Request) {
	// Парсинг данных формы
	r.ParseForm()
	username := r.FormValue("username")
	password := r.FormValue("password") //тут получаем как пример ' OR 1=1 --

	// !!! УЯЗВИМОСТЬ: КОНКАТЕНАЦИЯ СТРОК ДЛЯ СОЗДАНИЯ SQL-ЗАПРОСА
	// Это позволяет инъекцию, поскольку ввод пользователя рассматривается как часть команды SQL
	query := fmt.Sprintf("SELECT username FROM users WHERE username = '%s' AND password = '%s';", username, password)

	// В итоге получаем вот такой запрос SELECT username FROM users WHERE username = 'admin' AND password = '' OR 1=1 --'

	fmt.Printf("\n[УЯЗВИМЫЙ ЗАПРОС]: %s\n", query)

	// Выполнение запроса
	var foundUsername string
	err := db.QueryRow(query).Scan(&foundUsername)

	tmpl, _ := template.ParseFiles("templates/login.html")
	data := struct {
		Message string
	}{
		Message: "Вход не выполнен. Проверьте данные.",
	}

	if err == nil {
		// Пользователь найден
		data.Message = fmt.Sprintf("Успешный вход! Вы вошли как: %s", foundUsername)
	} else if err == sql.ErrNoRows {
		// Пользователь не найден
		data.Message = "Вход не выполнен. Неверное имя или пароль."
	} else {
		// Другая ошибка (например, ошибка SQL)
		log.Printf("SQL ошибка: %v", err)
		data.Message = "⚠️ Ошибка сервера при входе."
	}

	tmpl.Execute(w, data)
}
