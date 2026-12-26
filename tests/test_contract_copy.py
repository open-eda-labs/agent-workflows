import hashlib
import pathlib

# Cópia de triage-contract@07802d1d97f080dcd3b6566dbf840d3039402be6 (schemas/alert-event.yaml e recommendation.yaml, cada um com 1 linha de cabeçalho).
# Ao atualizar a cópia, troque o commit acima e o hash juntos; sem isso a cópia diverge da origem em silêncio.
SHA256 = "4710d66067b19c7c8db62615605a9bfb39ab5f62a86fe284a28fa06fda186b25"


def test_contract_copy_matches_pinned_origin():
    h = hashlib.sha256()
    for f in sorted((pathlib.Path(__file__).parent / "contract").iterdir()):
        h.update(f.name.encode() + f.read_bytes())
    assert h.hexdigest() == SHA256
