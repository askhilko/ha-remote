"""Generate TLS keys locally, verify issued certificates, and load private files."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from homeassistant.helpers.storage import Store
from .const import DOMAIN


def generate():
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()


def csr(key, hostname):
    private = serialization.load_pem_private_key(key.encode(), None)
    return (x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), False)
        .sign(private, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


def validate(certificate, key, hostname, ca_path):
    cert = x509.load_pem_x509_certificate(certificate.encode())
    issuer_data=ca_path.encode() if isinstance(ca_path,str) and ca_path.startswith('-----BEGIN CERTIFICATE-----') else Path(ca_path).read_bytes()
    issuer = x509.load_pem_x509_certificate(issuer_data)
    cert.verify_directly_issued_by(issuer)
    private = serialization.load_pem_private_key(key.encode(), None)
    if cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError('certificate_key_mismatch')
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if len(names) != 1 or names.get_values_for_type(x509.DNSName) != [hostname]:
        raise ValueError('certificate_hostname_mismatch')
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('leaf_is_ca')
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError('certificate_time_invalid')
    return cert.not_valid_after_utc


def files(hass, installation_id, key=None, certificate=None, *, remove=False):
    if not re.fullmatch('[a-f0-9]{24}', installation_id):
        raise ValueError('invalid_installation_id')
    directory = Path(hass.config.path('.ha_remote_tls'))
    if remove and not directory.exists():
        return
    directory.mkdir(mode=0o700, exist_ok=True)
    mode = directory.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077:
        raise ValueError('unsafe_tls_directory')
    paths = [directory / (installation_id + suffix) for suffix in ('.key', '.crt')]
    if remove:
        for path in paths:
            path.unlink(missing_ok=True)
        return
    for path, value in zip(paths, (key, certificate)):
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=installation_id)
        try:
            with os.fdopen(fd, 'w') as output:
                output.write(value)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(paths[1], paths[0])
    return context


async def context(api, identity):
    store = Store(api.hass, 1, DOMAIN + '.tls.' + identity['installation_id'], private=True, atomic_writes=True)
    saved = await store.async_load()
    if not saved or saved.get('epoch') != identity['epoch']:
        saved = {'epoch': identity['epoch'], 'key': await api.hass.async_add_executor_job(generate)}
        await store.async_save(saved)
    renew = True
    if saved.get('certificate'):
        try:
            expiry = await api.hass.async_add_executor_job(validate, saved['certificate'], saved['key'], identity['hostname'], api.config.get('issuer_ca',api.config.get('ca')))
            renew = expiry < datetime.now(timezone.utc) + timedelta(hours=6)
        except Exception:
            pass
    if renew:
        request = await api.hass.async_add_executor_job(csr, saved['key'], identity['hostname'])
        result = await api.authorized('certificate', identity, {'csr': request})
        await api.hass.async_add_executor_job(validate, result['certificate'], saved['key'], identity['hostname'], api.config.get('issuer_ca',api.config.get('ca')))
        saved['certificate'] = result['certificate']
        await store.async_save(saved)
    return await api.hass.async_add_executor_job(files, api.hass, identity['installation_id'], saved['key'], saved['certificate'])
