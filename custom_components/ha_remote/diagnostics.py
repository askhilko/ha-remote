"""No entry data, tokens, endpoints, paths, codes or account data in diagnostics."""
async def async_get_config_entry_diagnostics(hass, entry):
    return entry.runtime_data.diagnostics() if hasattr(entry, 'runtime_data') else {'state': 'not_loaded'}
