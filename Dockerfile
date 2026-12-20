FROM python:3.12-slim
WORKDIR /app
COPY bolaproof/ bolaproof/
COPY demo/ demo/
COPY README.md LICENSE ./
ENTRYPOINT ["python3", "-m", "bolaproof.agent"]
CMD ["--help"]
