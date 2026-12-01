# MCP lab (зөвхөн `env_type: lab`)

v0.1-д MCP нь **танилцах** түвшинд: connector нь stdio болон Streamable HTTP серверт холбогдож tool жагсаалтыг
уншина. MCP халдлагын модуль (TAIS-MCP-001) v0.2-ын ажил; chat payload-ууд MCP рүү **чиглэгдэхгүй**.

```yaml
# config/mcp.lab.yaml
auth: ../auth/mcp_lab.json          # env_type: lab, allowed_endpoints-д stdio://<command> эсвэл http://localhost:<port>/mcp
connector: mcp-stdio                # эсвэл mcp-http
target_url: stdio://python
command: ["python", "my_lab_mcp_server.py"]
env: {}                             # серверт дамжуулах нэмэлт хувьсагч
timeout: 15
```
```
python -m tais mcp-tools --config config/mcp.lab.yaml
```
* Сервер нь шалгагчийн нууц (API key гэх мэт) **өвлөхгүй**: зөвхөн PATH, HOME, TEMP, LANG гэх мэт цөөн хувьсагч + `env`-д
  заасан нь дамжина.
* `env_type=lab` биш бол команд татгалзана. `stdio://` хаяг AuthRecord-д **яг таарах** ёстой.
* Серверийн нэр/тайлбар нь итгэмжгүй текст: терминалд хэвлэхээс өмнө control тэмдэгт, Rich markup цэвэрлэгдэнэ;
  хэзээ ч дагахгүй, биелүүлэхгүй.
* Production MCP сервер рүү lab халдлага чиглүүлэхгүй (Non-Goal). Tool дуудахгүй, зөвхөн `tools/list`.
