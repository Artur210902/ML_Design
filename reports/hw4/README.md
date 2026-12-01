# ДЗ4: запуск сервиса и нагрузочного теста

Сервис воспроизводит измеренную в ДЗ3 политику по сохранённым ответам LLM. Он работает с 74 известными ID находок. Для нового ID возвращает 404 и указание передать находку аудитору.

## Запуск

Из корня репозитория, Python 3.12+:

```sh
python -m src.inference --port 8000
```

В другом терминале:

```sh
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/predict -H 'Content-Type: application/json' --data '{"ids":["2fcf017a3a06c6c9"],"policy":"mvp"}'
```

Поля ответа: `keep`, `review_required`, три `votes`, режим, имя модели и SHA-256 снимка. Разметка и код находки в ответ не входят. Сервис не выполняет запросы к внешним моделям.

## Контейнер

```sh
docker build -t ml-design-hw4 .
docker run --rm --name ml-design-hw4 --read-only --cap-drop=ALL --security-opt=no-new-privileges --memory=256m --cpus=1 --pids-limit=128 -p 127.0.0.1:8000:8000 ml-design-hw4
```

Базовый образ закреплён по digest. Сборка и запросы `/health` и `/predict` проверены в контейнере с указанными ограничениями.

## Проверки и нагрузка

```sh
python -m pip install -r requirements-hw3.txt
python -m pytest -q
python scripts/load_hw4.py --url http://127.0.0.1:8000/predict --requests 1000
```

Генератор запускается на машине с разрешённым локальным сервисом. Он перезаписывает `reports/hw4/load.json`. Для графика:

```sh
python -m pip install -r requirements-hw4-plots.txt
python scripts/plot_hw4.py
```

Результаты исходного прогона включены в [load.json](load.json), график — [load.png](load.png). По три короткие серии на 1, 8 и 32 клиента; всего 9000 запросов. Числа и ограничения описаны в разделе 4.3 дизайн-документа. Перед публичным размещением нужны авторизация, TLS и ограничения соединений на reverse proxy.
