# pipelinelint-ci

Zero-dependency **GitHub Actions workflow security linter** (`permissions`, unpinned actions, `pull_request_target`, shell script injection) and **CycloneDX 1.5 SBOM** generator for Python `requirements.txt`.

## Usage & Test

```bash
python src/pipelinelint.py --workflow .github/workflows/ci.yml
python src/pipelinelint.py --requirements requirements.txt --out sbom.json
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
