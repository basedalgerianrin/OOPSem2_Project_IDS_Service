# IDS Service

An intrusion detection microservice written in Java with Spring Boot. It pulls login attempts from another service, looks for brute-force and SQL injection patterns, and stores what it finds as alerts.

I built it for my second-semester OOP module at ATU. I later deployed it alongside a small business web app, where it monitors the real login page.

![Deployed architecture](docs/ids_siem_architecture.png)

## How it works

1. The web app records every login attempt (username, success or failure, time). It never records passwords.
2. When a scan runs, the IDS fetches those attempts through an OpenFeign client.
3. Two detection rules run over the attempts:
   - **Brute force** ([MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)): 5 or more failed logins for the same username.
   - **SQL injection** ([MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/)): SQL patterns in the username field, such as `'`, `--`, `1=1`, `UNION` or `DROP`.
4. Each match is saved as an alert with a type, description, username, severity and timestamp.

## API

| Method | Endpoint | What it does |
|--------|----------|--------------|
| GET | `/api/alerts` | List all alerts |
| GET | `/api/alerts/{id}` | Get one alert |
| GET | `/api/alerts/user/{username}` | Get all alerts for one user |
| GET | `/api/alerts/analyze` | Run a scan and return the new alerts |

Swagger UI is at `/swagger-ui.html` and the H2 console is at `/h2-console`.

## Project structure

```
src/main/java/ie/atu/ids_service/
├── client/       LogInAttemptClient  (OpenFeign client for the web target)
├── controller/   AlertController     (REST endpoints)
├── dto/          LogInAttemptDTO
├── model/        Alert               (JPA entity)
├── repository/   AlertRepository
└── service/      DetectionService    (detection rules)
```

## Running it locally

You need JDK 25. The IDS reads login attempts from the companion service [OOPSem2_Project](https://github.com/basedalgerianrin/OOPSem2_Project), which runs on port 8081.

```bash
./mvnw spring-boot:run    # IDS starts on port 8082
curl http://localhost:8082/api/alerts/analyze
```

## Branches

- `Sami.H`: the module version. It uses an in-memory H2 database and talks to the companion service on localhost.
- `business-deploy`: the production version. It adds a Dockerfile, a configurable target URL, a shared-secret header on every request to the web app, and a file-based H2 database on its own volume. It runs on an internal Docker network, behind the web app and Cloudflare, and is never exposed to the internet.

## Tech

Java 25 · Spring Boot 4 · Spring Cloud OpenFeign · Spring Data JPA · H2 · springdoc OpenAPI · Lombok · Docker
