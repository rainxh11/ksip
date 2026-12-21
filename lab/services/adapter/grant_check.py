"""Verify the application database role cannot write fixture rows."""
import service

connection = service.connect()
try:
    try:
        with connection.cursor() as cursor:
            cursor.execute("INSERT INTO routes(extension, decision) VALUES ('999', 'allow')")
    except Exception as error:
        if service.KIND == 'postgres':
            assert getattr(error, 'pgcode', None) == '42501', 'failure was not permission denied'
        else:
            assert getattr(error, 'args', (None,))[0] == 1142, 'failure was not permission denied'
        print(service.KIND, 'write denied')
    else:
        raise AssertionError('read-only database grant allowed INSERT')
finally:
    connection.close()
