all: clean
	@echo "  GO  dist/ag_stealthpalace_service.so"
	@mkdir -p dist
	@cp config.yaml ax_config.axs ./dist/
	@go mod tidy -e 2>/dev/null || true
	@GOEXPERIMENT=jsonv2,greenteagc go build -buildmode=plugin -ldflags="-s -w" -o ./dist/ag_stealthpalace_service.so .

clean:
	@rm -rf dist
