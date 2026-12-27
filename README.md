# Eclipse Updates

Публичные файлы обновлений и сервер авторизации Eclipse Launcher.

## Клиент и обновления

- Манифест обновлений (подписан RSA-PSS/SHA-256): https://raw.githubusercontent.com/smekxxx/eclipse-updates/main/update.properties
- Клиент: https://github.com/smekxxx/eclipse-updates/releases/download/v2.1.0/EclipseClient.zip
- Лаунчер сам проверяет манифест, скачивает архив во временную папку, проверяет SHA-256 и подпись, а установку выполняет отдельным процессом `EclipseUpdater.exe` с резервной копией и откатом.

## Сервер авторизации (Render Free + Supabase Free PostgreSQL)

В репозитории лежит готовый сервер: `server/auth_server.py`, `requirements.txt`, `render.yaml`, `database/schema_postgres.sql`.

1. Supabase: создайте бесплатный проект и выполните `database/schema_postgres.sql` в SQL Editor (или дайте серверу создать таблицы при первом старте).
2. Supabase → Connect → Session Pooler: скопируйте connection string (это `DATABASE_URL`).
3. Render → New → Blueprint → выберите репозиторий `smekxxx/eclipse-updates`. Render прочитает `render.yaml` (Free, health check `/health`, запуск `python server/auth_server.py serve`).
4. В Render → Environment задайте `DATABASE_URL` (значение из Supabase). Секреты в репозиторий не добавляются.
5. Проверьте `https://<ваш-сервис>.onrender.com/health` — должен вернуться HTTP 200 и `{"status":"ok","service":"eclipse-auth"}`.

Пароли хранятся только как PBKDF2-HMAC-SHA256 хеши, токены сессий — как SHA-256 хеши; один профиль имеет одну активную сессию.

### Подтверждение email (опционально, Resend SMTP)

По умолчанию `REQUIRE_EMAIL_VERIFICATION=0`. Включать `1` можно только после подтверждения домена отправителя в Resend и добавления в Render переменных `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` (подробности в `.env.example` локального проекта).

## Ограничения бесплатных тарифов

Render Free засыпает после ~15 минут без запросов (пробуждение около минуты), файловая система эфемерна — поэтому аккаунты хранятся в Supabase PostgreSQL. Supabase Free: 500 MB, проект может приостанавливаться при низкой активности. Это beta-инфраструктура без SLA.
