from django.urls import path

from presentation.commandlog import views

urlpatterns = [
    path("api/radius/commands", views.commands, name="api-radius-commands"),
    path("api/radius/commands/sessions", views.sessions, name="api-radius-command-sessions"),
    path("api/radius/commands/notes/<slug:note>/dismiss", views.dismiss_note, name="api-radius-command-dismiss"),
    path("api/hardware-alarms/<int:alarm_id>/dismiss", views.dismiss_alarm, name="api-hardware-alarm-dismiss"),
    path("api/hardware-alarms/<int:alarm_id>/silence", views.silence_alarm, name="api-hardware-alarm-silence"),
    path("api/hardware-alarms/silence", views.silence_all_alarms, name="api-hardware-alarms-silence"),
    path("api/break-glass/<int:row_id>/acknowledge", views.acknowledge_break_glass,
         name="api-break-glass-acknowledge"),
]
