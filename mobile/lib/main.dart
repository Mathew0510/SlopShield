import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

void main() => runApp(const SlopShieldApp());

class SlopShieldApp extends StatelessWidget {
  const SlopShieldApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'SlopShield Pro',
      theme: ThemeData(
        colorSchemeSeed: const Color(0xFF4F46E5),
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});
  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  static const String apiBase = 'http://10.0.2.2:8000';
  final _ctrl = TextEditingController(text: 'date-format-helper-ai');
  List<dynamic> _alerts = [];
  Map<String, dynamic>? _scanResult;
  bool _loading = false;

  @override
  void initState() {
    super.initState();
    _loadAlerts();
  }

  Future<void> _loadAlerts() async {
    try {
      final res = await http.get(Uri.parse('$apiBase/api/alerts'));
      if (res.statusCode == 200) {
        setState(() => _alerts = jsonDecode(res.body));
      }
    } catch (_) {}
  }

  Future<void> _scan() async {
    setState(() => _loading = true);
    try {
      final res = await http.post(
        Uri.parse('$apiBase/api/scan/package'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'package_name': _ctrl.text.trim(),
          'ecosystem': 'pypi',
          'live_fetch': true,
        }),
      );
      if (res.statusCode == 200) {
        setState(() => _scanResult = jsonDecode(res.body));
        _loadAlerts();
      }
    } finally {
      setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('SlopShield Pro')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _ctrl,
                    decoration: const InputDecoration(
                      labelText: 'Package Name (PyPI)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  onPressed: _loading ? null : _scan,
                  child: Text(_loading ? '...' : 'Scan'),
                ),
              ],
            ),
            if (_scanResult != null) ...[
              const SizedBox(height: 12),
              Card(
                child: ListTile(
                  title: Text('${_scanResult!['package_name']} — ${_scanResult!['verdict']}'),
                  subtitle: Text(_scanResult!['security_rationale']),
                ),
              ),
            ],
            const SizedBox(height: 16),
            const Align(
              alignment: Alignment.centerLeft,
              child: Text('Recent Incident Alerts', style: TextStyle(fontWeight: FontWeight.bold)),
            ),
            Expanded(
              child: ListView.builder(
                itemCount: _alerts.length,
                itemBuilder: (_, i) {
                  final a = _alerts[i];
                  return ListTile(
                    leading: const Icon(Icons.shield_outlined),
                    title: Text('${a['package_name']} (${a['verdict']})'),
                    subtitle: Text(a['summary']),
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}
