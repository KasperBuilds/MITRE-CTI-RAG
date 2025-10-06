# MITRE CTI RAG with Pinecone and Local LLM

Retrieve and answer questions about MITRE ATT&CK content using a lightweight RAG pipeline.  
This project builds an embedding index from the public MITRE CTI repository, stores it in Pinecone, and answers queries using a local LLM.

---

## 🌐 Overview

This tool enables **retrieval-augmented generation (RAG)** over the [MITRE CTI](https://github.com/mitre/cti) dataset.  
It embeds ATT&CK techniques, relationships, and threat actor data, stores them in **Pinecone**, and allows question answering through a **local model** (e.g., Ollama or a GGUF endpoint).

You can query specific techniques like `T1059` and receive summarised detection and mitigation insights from the MITRE dataset.

---

## ⚙️ Quick Start

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv && source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Export environment variables
export PINECONE_API_KEY=your_pinecone_key
export CYBER_EMBED_MODEL=nomic-embed-text
export CYBER_LLM_MODEL="hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF"
export CYBER_INDEX_PATH=cti_index.json

# 4. Initialise a Pinecone index
python RAG_mitre_cti_pinecone.py --init-index mitre-cti --region us-east-1 --cloud aws

# 5. Clone MITRE CTI repository
git clone https://github.com/mitre/cti.git cti

# 6. Build embeddings and upsert to Pinecone
python RAG_mitre_cti_pinecone.py --build --repo-path ./cti --index mitre-cti

# 7. Ask questions about MITRE ATT&CK
python RAG_mitre_cti_pinecone.py   --ask "What is T1059 and how is it detected?"   --index mitre-cti   --domain enterprise-attack   --type attack-pattern   --id T1059   --model "hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF"
```

---

## 📘 Example Output

```bash
Retrieved knowledge:
 - enterprise-attack | attack-pattern T1059 | Command and Scripting Interpreter (score=0.464)

Answer:
According to the MITRE ATT&CK technique document, [enterprise-attack | attack-pattern T1059 | Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/004), 
this technique refers to the use of command-line interfaces (CLI) and scripting languages to execute commands, scripts, or binaries on a target system.

T1059 is detected through monitoring for:
1. Command-line interactions
2. Scripting activities
3. Process creation and modification

Detection involves logging process execution with command-line arguments and monitoring script execution.
```

---

## 🧠 CLI Arguments

| Flag | Description |
|------|--------------|
| `--init-index <name>` | Create a Pinecone index |
| `--region <name>` | Pinecone region, e.g. `us-east-1` |
| `--cloud <provider>` | Cloud provider, e.g. `aws` |
| `--build` | Parse CTI repo and upsert embeddings |
| `--repo-path <path>` | Local path to MITRE CTI repo |
| `--index <name>` | Pinecone index name |
| `--ask "<question>"` | Query the index |
| `--domain <domain>` | e.g. `enterprise-attack` |
| `--type <type>` | e.g. `attack-pattern` |
| `--id <attack-id>` | e.g. `T1059` |
| `--model "<llm-id>"` | Local or remote model ID |

---

## 🔧 Environment Variables

| Variable | Default | Description |
|-----------|----------|-------------|
| `PINECONE_API_KEY` | *(required)* | Your Pinecone API key |
| `CYBER_EMBED_MODEL` | `nomic-embed-text` | Embedding model |
| `CYBER_LLM_MODEL` | `hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF` | LLM model |
| `CYBER_INDEX_PATH` | `cti_index.json` | Local JSON cache |
| `CYBER_CHUNK_CHARS` | `1300` | Characters per chunk |
| `CYBER_CHUNK_OVERLAP` | `200` | Overlap between chunks |
| `CYBER_TOP_K` | `6` | Top retrievals for context |

---

## 📂 Recommended Repository Layout

```
.
├── RAG_mitre_cti_pinecone.py
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
└── docs/
    └── usage.md
```

---

## 🧾 .gitignore

```gitignore
# Python cache
__pycache__/
*.pyc
.venv/
env/
venv/

# Local configs
.env
*.local

# Large data
cti/
*.json
*.parquet
*.feather

# OS
.DS_Store
```

---

## 🧩 requirements.txt

```text
pinecone-client>=5.0.0
pandas>=2.0.0
tldextract>=3.4.0
python-dateutil>=2.8.2
chardet>=5.2.0
pypdf>=4.0.0
ollama>=0.3.0
```

---

## 🧱 .env.example

```env
PINECONE_API_KEY=your_pinecone_key_here
CYBER_EMBED_MODEL=nomic-embed-text
CYBER_LLM_MODEL=hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF
CYBER_INDEX_PATH=cti_index.json
CYBER_CHUNK_CHARS=1300
CYBER_CHUNK_OVERLAP=200
CYBER_TOP_K=6
```

---

## 📦 What to Upload to GitHub

✅ **Upload**
- `RAG_mitre_cti_pinecone.py`
- `README.md`
- `requirements.txt`
- `.env.example`
- `.gitignore`
- `docs/usage.md` *(optional)*

🚫 **Do Not Upload**
- `cti/` (MITRE dataset)
- `cti_index.json`, `mitre_relationships.json`, `rag_index.json`
- Any local test files such as `fall25.json`
- `.venv/` or local model files

---

## 🧠 Credits

- **MITRE Corporation** — [MITRE/CTI](https://github.com/mitre/cti) dataset  
- **Pinecone.io** — Vector storage and retrieval  
- **Hugging Face / Ollama** — Local inference models  

---

## 🛡️ Security Notice

Do not share your Pinecone API key or environment files publicly.  
Generated embeddings and CTI data may contain sensitive indicators and should remain local or securely hosted.

---

## 📜 License

This repository builds upon MITRE’s ATT&CK dataset, which is available under [MITRE’s ATT&CK Terms of Use](https://attack.mitre.org/resources/terms-of-use/).  
All other source code is released under the MIT License.
