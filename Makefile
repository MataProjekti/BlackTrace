.PHONY: help up down restart logs test lint migrate migration seed shell-backend clean

# Default target
help:
	@echo "BLACKTRACE commands:"
	@echo "  make up             - Start the full local stack"
	@echo "  make down           - Stop and remove containers"
	@echo "  make restart        - Restart the local stack"
	@echo "  make logs           - Tail logs from all services"
	@echo "  make test           - Run backend tests in a one-off container"
	@echo "  make lint           - Run backend and frontend lint/type checks"
	@echo "  make migrate        - Apply database migrations"
	@echo "  make migration      - Generate an Alembic migration (usage: make migration MSG=\"add table\")"
	@echo "  make seed           - Seed local development data"
	@echo "  make shell-backend  - Open a shell in the backend container"
	@echo "  make clean          - Stop stack and remove volumes (destructive)"

up:
	docker compose up --build -d

down:
	docker compose down

restart:
	docker compose down
	docker compose up --build -d

logs:
	docker compose logs -f --tail=200

test:
	docker compose run --rm backend pytest

lint:
	docker compose run --rm backend ruff check .
	docker compose run --rm backend mypy app
	docker compose run --rm frontend npm run lint
	docker compose run --rm frontend npm run typecheck

migrate:
	docker compose run --rm backend alembic upgrade head

migration:
	@if [ -z "$(MSG)" ]; then echo "Usage: make migration MSG=\"describe change\""; exit 1; fi
	docker compose run --rm backend alembic revision --autogenerate -m "$(MSG)"

seed:
	docker compose run --rm backend python -m app.core.seed

shell-backend:
	docker compose run --rm backend sh

clean:
	docker compose down -v --remove-orphans