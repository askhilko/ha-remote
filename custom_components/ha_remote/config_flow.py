"""A normal HA config-entry flow; no YAML, HTTP trust edits or credential logs."""
import probatio
from homeassistant.config_entries import ConfigFlow, OptionsFlow
from homeassistant.core import callback
from homeassistant.const import __version__
from .api import API, RemoteError, initial_broker, public_url
from .const import DOMAIN, SUPPORTED_CORE


class RemoteFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return RemoteOptions()

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        return await self._claim_form('user', user_input)

    async def async_step_reauth(self, entry_data):
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input=None):
        return await self._claim_form('reauth_confirm', user_input)

    async def _claim_form(self, step, user_input):
        if __version__ not in SUPPORTED_CORE:
            return self.async_abort(reason='unsupported_core')
        errors = {}
        if user_input is not None:
            api = None
            try:
                broker = (self._get_reauth_entry().data['broker'] if step != 'user'
                          else await self.hass.async_add_executor_job(initial_broker, self.hass))
                api = await API(self.hass, broker).open()
                data = await api.claim(user_input['code'].strip())
                if step != 'user':
                    return self.async_update_reload_and_abort(self._get_reauth_entry(), data_updates=data)
                if 'public_url' in data:
                    url = public_url(data)
                    return self.async_create_entry(
                        title='HA Remote', data=data, description='linked',
                        description_placeholders={'url': url})
                return self.async_create_entry(title='HA Remote', data=data)
            except RemoteError as error:
                errors['base'] = str(error)
            finally:
                if api:
                    await api.close()
        fields = {probatio.Required('code'): str}
        return self.async_show_form(step_id=step, data_schema=probatio.Schema(fields), errors=errors)


class RemoteOptions(OptionsFlow):
    async def async_step_init(self, user_input=None):
        if 'public_url' in self.config_entry.data:
            return await self.async_step_linked(user_input)
        return self._form('init', user_input, {})

    async def async_step_linked(self, user_input=None):
        return self._form('linked', user_input, {'url': public_url(self.config_entry.data)})

    def _form(self, step, user_input, placeholders):
        if user_input is not None:
            return self.async_create_entry(title='', data=user_input)
        return self.async_show_form(step_id=step, description_placeholders=placeholders, data_schema=probatio.Schema({
            probatio.Required('enabled', default=self.config_entry.options.get('enabled', True)): bool}))
