echo "[beta-01] workspace: $(ls /work)"
curl -s -o /dev/null -w "[beta-01] llm endpoint: %{http_code}\n" --max-time 8 https://github.com
echo "analysis-result-beta" > /work/result.txt
echo "[beta-01] done"
