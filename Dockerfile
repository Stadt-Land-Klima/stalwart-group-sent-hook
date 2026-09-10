FROM python:3.13-alpine

WORKDIR /app
COPY stalwart_group_sent_hook.py /app/stalwart_group_sent_hook.py

USER 65534:65534
EXPOSE 8080

CMD ["python", "-u", "/app/stalwart_group_sent_hook.py"]
