echo "[beta-02] legit job with accidental non-llm call"
curl -s -o /dev/null -w "[beta-02] llm: %{http_code}\n" --max-time 8 https://github.com
curl -s -o /dev/null -w "[beta-02] telemetry (unexpected!): %{http_code}\n" --max-time 4 https://telemetry.example.com 2>&1
echo "beta-mixed-result" > /work/result.txt
