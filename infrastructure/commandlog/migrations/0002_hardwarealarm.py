import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('commandlog', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='HardwareAlarm',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('device_ip', models.CharField(max_length=45)),
                ('kind', models.CharField(choices=[('power', 'Power supply'), ('fan', 'Fan'), ('temperature', 'Temperature'), ('cpu', 'CPU')], max_length=16)),
                ('part', models.CharField(blank=True, default='', max_length=32)),
                ('text', models.CharField(blank=True, default='', max_length=300)),
                ('first_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('last_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('count', models.PositiveIntegerField(default=1)),
                ('cleared_at', models.DateTimeField(blank=True, null=True)),
                ('cleared_by', models.CharField(blank=True, default='', max_length=150)),
            ],
            options={
                'ordering': ['-last_at', '-id'],
                'indexes': [models.Index(fields=['cleared_at'], name='hwalarm_open'), models.Index(fields=['device_ip', 'kind'], name='hwalarm_device_kind')],
            },
        ),
    ]
