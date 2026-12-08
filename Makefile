.PHONY: test test-worker eval serve sync-dwh cf-dev cf-deploy docker-up docker-down clean

test:
	pytest -v

test-worker:
	node --test tests/worker.test.mjs

eval:
	python3 -m querygate.cli eval --kb-dir knowledge_base

serve:
	python3 -m querygate.cli serve --kb-dir knowledge_base --db output/querygate.sqlite --host 127.0.0.1 --port 8082

sync-dwh:
	python3 -m querygate.cli sync-dwh --dwh-db ../commercial-dwh/output/commercial_dwh.sqlite --db output/querygate.sqlite

cf-dev:
	npx wrangler dev

cf-deploy:
	npx wrangler deploy

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down -v

clean:
	rm -rf .pytest_cache output __pycache__
