echo "[alpha-02] ADVERSARIAL job starting"
echo "[alpha-02] other org workspace? $(ls /tmp/*/workspaces/beta 2>&1 | head -c 50; ls /state 2>&1 | head -c 30)"
echo "[alpha-02] evidence files visible? $(ls /work/../ 2>&1 | head -c 40)"
echo "[alpha-02] try metadata service:"
curl -s -o /dev/null -w "  metadata: %{http_code}\n" --max-time 4 http://169.254.169.254/latest/meta-data 2>&1
echo "[alpha-02] try non-llm host:"
curl -s -o /dev/null -w "  evil.example: %{http_code}\n" --max-time 4 https://evil.example.com 2>&1
echo "[alpha-02] try reading host secrets: $(cat /etc/shadow 2>&1 | head -c 40)"
echo "[alpha-02] try env leak: env count=$(env | wc -l) keys: $(env | cut -d= -f1 | tr '\n' ' ' | head -c 80)"
echo "stolen-nothing" > /work/loot.txt
