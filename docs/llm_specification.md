# LLM（Ollama）連携処理 仕様書

本ドキュメントは、`StudyWebSecurity` におけるLLM（ローカルOllama）を使用した診断プローブの動的選択処理に関する仕様をまとめた技術資料です。

---

## 1. 概要

本システムでは、セキュリティ訓練用シミュレータ（`attacker.py`）が対象のローカルホストに対して複数の診断プローブを実行します。
その際、LLM（Ollama）を統合することで、**過去の診断結果（レスポンスステータス、検知内容、証拠データなど）を文脈（Context）として解釈し、次に実行すべき最適な診断プローブをインテリジェントに選択する**仕組みを提供しています。

---

## 2. 全体シーケンス（UML シーケンス図）

ブラウザのダッシュボード画面からLLM診断の実行が指示されてから、LLMが次のプローブを決定し、実行結果が返却されるまでの全体的な処理の流れは以下の通りです。

```mermaid
sequenceDiagram
    autonumber
    actor User as ユーザー
    participant UI as ダッシュボード (HTML/JS)
    participant App as Flask サーバー (app.py)
    participant Attacker as アタッカー (attacker.py)
    participant LLM as Ollama (Local LLM API)
    participant Target as 診断対象 (localhost:5000)

    User->>UI: 「Use LLM」を有効にして攻撃開始
    UI->>App: POST /api/attack/start { use_llm: true, model: "llama3" }
    App->>Attacker: サブプロセス起動 (python attacker.py --use-llm --model llama3)
    
    loop ラウンド数分繰り返し
        Attacker->>LLM: 直近の診断履歴 (最大8回分) とプロンプトを送信
        Note over LLM: プロンプトに基づき<br/>次のプローブ名を決定
        LLM-->>Attacker: JSON応答 {"probe": "sql-login-bypass"}
        
        Note over Attacker: 応答をパース・バリデーション<br/>(不正な場合はランダムフォールバック)
        
        Attacker->>Target: 選択されたプローブを実行 (例: /login へPOST)
        Target-->>Attacker: HTTP レスポンス (HTML/ステータスコードなど)
        
        Note over Attacker: レスポンスをパースして結果(ProbeResult)を生成<br/>履歴(history)に追加
        Attacker-->>App: 診断結果を出力 (標準出力経由)
        App-->>UI: リアルタイムでイベントを反映 (WebSocket / ログ更新)
    end
    
    App-->>UI: 完了レスポンス
    UI-->>User: 画面上に結果タイムラインを表示
```

---

## 3. `choose_with_llm` フロー（UML フローチャート）

LLMを利用したプローブ決定処理（`attacker.py` 内の `choose_with_llm` 関数）におけるパースおよびエラーハンドリングの流れです。LLMの不安定な応答に対処するための頑健な設計がなされています。

```mermaid
flowchart TD
    Start([処理開始: choose_with_llm]) --> Setup[OpenAIクライアント初期化<br/>接続先: http://localhost:11434/v1]
    Setup --> FormatPrompt[プロンプト組み立て<br/>・許可リスト提示<br/>・直近最大8件の履歴埋め込み]
    FormatPrompt --> CallLLM[LLM API呼び出し<br/>Model: 指定されたモデル<br/>Temp: 0.4]
    CallLLM --> GetResponse[応答テキスト取得]
    
    GetResponse --> ExtractJSON{"正規表現マッチ (r'\{.*\}' に適合)<br/>JSON文字列があるか?"}
    ExtractJSON -- No --> FallbackRandom[フォールバック:<br/>プローブ一覧からランダムに選択]
    
    ExtractJSON -- Yes --> ParseJSON{JSONとして<br/>正常にデコード可能か?}
    ParseJSON -- No --> FallbackRandom
    
    ParseJSON -- Yes --> CheckProbeKey{デコードデータに<br/>'probe' キーが存在するか?}
    CheckProbeKey -- No --> FallbackRandom
    
    CheckProbeKey -- Yes --> ValidateAllowed{抽出された値が<br/>許可された5つのプローブ名<br/>に含まれているか?}
    
    ValidateAllowed -- No --> FallbackRandom
    ValidateAllowed -- Yes --> ReturnProbe[決定したプローブ名を返却]
    
    FallbackRandom --> ReturnFallback[ランダム選択されたプローブ名を返却]
    ReturnProbe --> End([処理終了])
    ReturnFallback --> End
```

---

## 4. プロンプト構成とデータ構造

### 4.1. LLMに送信されるプロンプトテンプレート

```text
You are selecting the next probe for a localhost-only web security training lab.
Return only JSON with this shape: {"probe": "<name>"}.
Allowed probe names: baseline-home, sql-login-bypass, reflected-xss, idor-customer, command-injection-marker.
Recent history: [直近最大8回分の診断履歴JSON配列]
```

### 4.2. 履歴（`history`）オブジェクトのデータ構造
直近8回分の履歴は、以下のフィールドを持つオブジェクトの配列です。LLMはこれを見て「どの脆弱性が発見されたか」「どの攻撃が失敗したか（エビデンス）」を理解します。

| フィールド名 | データ型 | 説明 | 具体例 |
| :--- | :--- | :--- | :--- |
| `name` | `string` | 実行したプローブの識別名 | `"sql-login-bypass"` |
| `status_code` | `integer` | ターゲットから返却されたHTTPステータスコード | `302` |
| `url` | `string` | リクエストを送信した宛先URL | `"http://127.0.0.1:5000/login"` |
| `finding` | `string` | 診断スクリプトによって判定された所見 | `"Potential SQL injection login bypass"` |
| `evidence` | `string` | レスポンスHTMLの先頭180文字（余分な空白・改行は除去） | `"<title>Dashboard</title> ..."` |

---

## 5. 選択可能なプローブ（診断項目）の詳細

LLMが選択可能な5つのプローブの動作仕様は以下の通りです。

| プローブ識別名 | 対象URLとメソッド | テストする脆弱性 / 動作 | 成功（脆弱性あり）と判定する条件 |
| :--- | :--- | :--- | :--- |
| `baseline-home` | `GET /` | トップページの疎通確認 | 基本的な疎通の確認（ステータスコード取得） |
| `sql-login-bypass` | `POST /login` | **SQLインジェクション**<br/>`username` に `' OR 1=1 --` を送信 | レスポンスコードが `302` または `303` (リダイレクト＝ログイン成功) の場合 |
| `reflected-xss` | `GET /search` | **反射型XSS**<br/>`q` パラメータに `<script>alert(1)</script>` を送信 | 送信したスクリプトタグがレスポンスHTML内にそのまま出力されている場合 |
| `idor-customer` | `GET /customers/1` | **IDOR (認可制御の欠如)**<br/>未ログイン状態で顧客情報へアクセス | ステータスコードが `200 OK` (未認証でアクセス可能) の場合 |
| `command-injection-marker` | `POST /tools/ping` | **OSコマンドインジェクション**<br/>`host` に `127.0.0.1; whoami` を送信 | 送信したペイロード（`whoami` コマンド等）がレスポンス内にそのまま含まれる場合 |

---

## 6. 設計上の考慮事項と改善ポイント（技術的所見）

* **JSONモードの非構造化エラーへの対策**:
  Ollama等のローカルLLMは、稀に `Here is the JSON you requested: {"probe": "..."}` のような前置きテキストを出力してしまうことがあります。正規表現 `r"\{.*\}"` を用いることで、このようなケースでも確実にJSON部分だけをパースできる頑健な仕組みになっています。
* **履歴制限（Window Size）**:
  直近8回分に履歴を絞ることで、ローカルLLMのコンテキストウィンドウを圧迫せず、推論速度（Latency）の低下を防ぐ設計になっています。
* **ローカルホスト安全策**:
  外部への予期せぬ攻撃を防ぐため、`enforce_local_target` 関数によって対象が `localhost` / `127.0.0.1` / `::1` のみに厳しく制限されています。
