all: clean
	@echo "  GO  dist/ag_peinfect_service.so"
	@mkdir -p dist
	@cp config.yaml ax_config.axs ./dist/
	@cp -r runtime ./dist/runtime
	@go mod tidy -e 2>/dev/null || true
	@GOEXPERIMENT=jsonv2,greenteagc go build -buildmode=plugin -ldflags="-s -w" -o ./dist/ag_peinfect_service.so .

clean:
	@rm -rf dist
