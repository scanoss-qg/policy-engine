.PHONY: build test test-race lint migrate-up migrate-down run clean

build:
	go build -o bin/policycserver ./cmd/policycserver
	go build -o bin/policyc ./cmd/policyc

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

lint:
	golangci-lint run

migrate-up:
	migrate -path migrations -database "$$DB_DSN" up

migrate-down:
	migrate -path migrations -database "$$DB_DSN" down

run: build
	./bin/policycserver

clean:
	rm -rf bin/
