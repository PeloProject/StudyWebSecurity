# StudyWebSecurity

ローカル環境だけで Web セキュリティを学ぶためのダミー CRM、攻撃シミュレータ、防御ツールです。

## 構成

- `app.py`: 脆弱な挙動と防御モードを持つダミー CRM サイト
- `attacker.py`: `http://127.0.0.1:5000` だけを対象にする攻撃シミュレータ
- `defender.py`: アクセスログを集計し、疑わしいリクエストを表示する CLI
- `instance/security_lab.sqlite3`: アプリ起動時に作成される SQLite DB

## 起動

```powershell
python -m pip install -r requirements.txt
python app.py
```

ブラウザで `http://127.0.0.1:5000` を開きます。

## 攻撃シミュレータ

別のターミナルで実行します。

```powershell
python attacker.py --rounds 8
```

Ollama/OpenAI 互換 API にプローブ選択を任せる場合も、任意コードは実行せず、許可済みプローブだけを呼び出します。

```powershell
python attacker.py --use-llm --rounds 8
```

## 防御ツール

```powershell
python defender.py summary
python defender.py watch
python defender.py waf on
python defender.py waf off
```

防御モードを有効化すると、典型的な SQLi/XSS/パストラバーサル/コマンド注入風ペイロードをアプリ側でブロックします。
