# Podman / Docker 실행

컨테이너는 호스트의 `127.0.0.1:5000`에만 포트를 공개합니다. 다른 PC에서 접속할 수 없도록 포트 바인딩을 `127.0.0.1`로 유지하세요.

## 첫 실행

PowerShell에서 프로젝트 폴더로 이동해 실행합니다. 현재 로컬 앱의 데이터베이스를 컨테이너에서도 쓰려면 앱을 종료한 상태에서 첫 줄의 복사도 함께 실행하세요.

```powershell
New-Item -ItemType Directory -Force data
Copy-Item pwpocket.sqlite3 data\pwpocket.sqlite3
$secret = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))").Trim()
Set-Content -Encoding ascii .env "PW_POCKET_SECRET_KEY=$secret"
podman compose up --build -d
```

이후에는 `podman compose up -d`로 시작할 수 있습니다. 브라우저 주소는 `http://127.0.0.1:5000`입니다.

```powershell
podman compose logs -f
podman compose down
```

`compose.yaml`은 `pw-pocket:local` 이미지를 빌드합니다. 직접 빌드만 하려면 `podman build -t pw-pocket:local .`을 실행하세요. Docker를 쓰는 경우 명령의 `podman compose`를 `docker compose`로 바꾸면 됩니다.

`.env`에는 세션 암호화 키가 있으므로 공유하거나 커밋하지 마세요. SQLite 데이터는 `data\pwpocket.sqlite3`에 남습니다.
