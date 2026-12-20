FROM python:3.12-alpine
WORKDIR /app
COPY app.py README.md LICENSE ./
COPY assets ./assets
RUN adduser -D kirra && chown -R kirra /app
USER kirra
EXPOSE 8769
CMD ["python3", "app.py"]
