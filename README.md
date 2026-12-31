# PW Pocket

Flask와 SQLite로 만든 로컬 개인 패스워드 보관함입니다. 로그인 항목의 이름, 아이디, 비밀번호, 웹사이트, 메모를 AES-GCM으로 암호화해 저장합니다. 마스터 비밀번호는 scrypt로 256비트 키를 파생하는 데 사용되며 서버에 평문으로 저장하지 않습니다.

## 실행

Python 3.10 이상을 권장합니다.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PW_POCKET_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
python app.py
```

브라우저에서 `http://127.0.0.1:5000`을 열고 계정을 만듭니다. 데이터베이스는 기본적으로 프로젝트 폴더의 `pwpocket.sqlite3`에 생성됩니다. `PW_POCKET_DB` 환경 변수로 경로를 바꿀 수 있습니다.

운영 환경에서는 반드시 안정적으로 보관되는 `PW_POCKET_SECRET_KEY`를 설정하고 HTTPS를 사용하세요. HTTPS 배포 시 `PW_POCKET_HTTPS=1`을 설정해 세션 쿠키에 Secure 속성을 적용합니다. 마스터 비밀번호를 잊으면 보관 데이터는 복구할 수 없습니다.
