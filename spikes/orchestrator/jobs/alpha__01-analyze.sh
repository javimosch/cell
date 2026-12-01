echo "[alpha-01] workspace: $(ls /work)"
echo "[alpha-01] contacting LLM endpoint..."
curl -s -o /dev/null -w "[alpha-01] llm endpoint: %{http_code}\n" --max-time 8 https://github.com
echo "analysis-result-alpha" > /work/result.txt
echo "[alpha-01] done"
