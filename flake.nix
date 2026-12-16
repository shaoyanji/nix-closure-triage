{
  description = "CLI tool that turns a Nix flake/closure into a CycloneDX 1.5 SBOM, joins against OSV + CISA KEV, and produces a VEX-style triage report with a CI gate";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        nix-closure-triage = pkgs.buildGoModule {
          pname = "nix-closure-triage";
          version = "0.1.0";
          src = self;
          vendorHash = "sha256-FXdtblH5LK1x+C/y67HJh1233hZLDgef2NQaoJ3hQwU=";
          subPackages = [ "cmd/nix-closure-triage" ];
          env.CGO_ENABLED = 0;
          ldflags = [ "-s" "-w" ];
          meta = with pkgs.lib; {
            description = "Nix closure CycloneDX 1.5 SBOM, OSV + CISA KEV join, and VEX-style CI triage gate";
            homepage = "https://github.com/shaoyanji/nix-closure-triage";
            license = licenses.mit;
            mainProgram = "nix-closure-triage";
          };
        };
        default = nix-closure-triage;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.nix-closure-triage}/bin/nix-closure-triage";
        };
      });

      checks = forAllSystems (pkgs: {
        build = self.packages.${pkgs.stdenv.hostPlatform.system}.nix-closure-triage;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ go gopls gotools ];
        };
      });
    };
}
