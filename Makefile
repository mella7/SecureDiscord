.PHONY: init up down logs test lint smoke cli vagrant clean

init:            ## generate .env and the LDAP/RabbitMQ seed files
	python3 scripts/bootstrap.py

up: init         ## build and start everything on this machine
	docker compose up -d --build --wait
	@echo "open http://localhost:8080  (demo password is DEMO_PASSWORD in .env)"

down:
	docker compose down

logs:
	docker compose logs -f ca web

test:            ## unit tests + JS/Python crypto interop (needs node)
	pytest

lint:
	ruff check . && ruff format --check .

smoke:           ## end-to-end check against the running stack
	set -a; . ./.env; set +a; SD_URL=http://localhost:8080 SD_PASSWORD="$$DEMO_PASSWORD" python3 scripts/smoke_test.py

vagrant:         ## three VMs: directory, broker, app
	python3 scripts/bootstrap.py --public-host 192.168.56.12
	vagrant up

clean:           ## stop and delete all data, including the CA key
	docker compose down -v
