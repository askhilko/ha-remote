"""Locally installable preview; manages its own entry lifetime only."""
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, __version__
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from .const import DOMAIN, SUPPORTED_CORE
from .runtime import Runtime


async def async_setup_entry(hass, entry):
    if __version__ not in SUPPORTED_CORE:
        raise ConfigEntryError('unsupported_core')
    runtime = Runtime(hass, entry)
    entry.runtime_data = runtime
    await hass.config_entries.async_forward_entry_setups(entry, ['binary_sensor'])
    entry.async_on_unload(async_at_started(hass, runtime.start))

    async def stopped(event):
        await runtime.stop()

    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, stopped))
    entry.async_on_unload(entry.add_update_listener(updated))
    return True


async def updated(hass, entry):
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass, entry):
    await entry.runtime_data.stop()
    return await hass.config_entries.async_unload_platforms(entry, ['binary_sensor'])


async def async_remove_entry(hass, entry):
    if entry.data.get('transport_version') == 2:
        from .api import API
        from .certificates import files
        api = None
        try:
            api = await API(hass, entry.data['broker']).open()
            await api.authorized('unregister', entry.data, {})
        except Exception:
            # Offline deletion always closes local access; an operator must
            # revoke the remote device if the server could not be reached.
            pass
        finally:
            if api:
                await api.close()
        await Store(hass, 1, DOMAIN + '.tls.' + entry.data['installation_id'], private=True, atomic_writes=True).async_remove()
        await hass.async_add_executor_job(lambda: files(hass, entry.data['installation_id'], remove=True))
    await Store(hass, 1, DOMAIN + '.claim', private=True, atomic_writes=True).async_remove()
