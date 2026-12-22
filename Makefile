COMPOSE = docker compose -f lab/docker-compose.yml
SEED ?= 0
PROFILE ?= everyday
SECONDS ?= 60
PYTHON ?= python3

.PHONY: test eval eval-cic lab-up lab-down lab-test attack normal

test:
	$(PYTHON) -m pytest

# Rebuilds every number and chart from the captures in eval/captures.
eval:
	$(PYTHON) -m eval.run

# make eval-cic CIC=folder   (see eval/CIC-IDS2017.md)
eval-cic:
	$(PYTHON) -m eval.cic prepare $(CIC)
	$(PYTHON) -m eval.cic score $(CIC)

lab-up:
	mkdir -p runs
	docker build -q -t nids-lab -f lab/Dockerfile .
	$(COMPOSE) up -d --wait

lab-down:
	$(COMPOSE) down

# Needs the lab to be running.
lab-test:
	$(PYTHON) -m pytest -m lab

# make attack SCENARIO=syn_scan   (names are in lab/attack.py)
attack:
	lab/run.sh $(SCENARIO) $(SEED) $(PROFILE)

normal:
	lab/run.sh normal $(SEED) $(PROFILE) $(SECONDS)
