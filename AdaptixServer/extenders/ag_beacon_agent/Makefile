LIB := ../ag_beacon_lib

all: clean
	@ echo "    * Building ag_agent_beacon plugin"
	@ mkdir dist
	@ cp config.yaml ax_config.axs ./dist/
	@ cp -r $(LIB)/src_java ./dist/src_java
	@ cp $(LIB)/bof/bof2.o $(LIB)/bof/t2.o ./dist/
	@ GOEXPERIMENT=jsonv2,greenteagc go build -buildmode=plugin -ldflags="-s -w" -o ./dist/ag_agent_beacon.so pl_main.go
	@ echo "      done..."

	@ echo "    * Building agent"
	@ $(MAKE) -C $(LIB)/src_beacon --no-print-directory
	@ for d in objects_http objects_smb objects_tcp objects_dns; do cp -r $(LIB)/src_beacon/$$d ./dist/$$d; done
	@ echo "      done..."

clean:
	@ rm -rf dist
