// Test program for airlock (MIT): 2-D / 3-D SetLength, ordered AnsiString compares, a nested procedure.
program rtltest;

{$APPTYPE CONSOLE}
{$O-}

type
  TGrid = array of array of Integer;
  TCube = array of array of array of Integer;

var
  Grid: TGrid;
  Cube: TCube;
  A, B: AnsiString;
  Msg: string;
  Rows, Cols, Depth: Integer;

procedure Fill(N: Integer);
begin
  case N of
    0: Msg := 'label alpha';
    1: Msg := 'label bravo';
    2: Msg := 'label charlie';
    3: Msg := 'label delta';
    4: Msg := 'label echo';
    5: Msg := 'label foxtrot';
    6: Msg := 'label golf';
    7: Msg := 'label hotel';
    8: Msg := 'label india';
    9: Msg := 'label juliet';
    10: Msg := 'label kilo';
    11: Msg := 'label lima';
    12: Msg := 'label mike';
    13: Msg := 'label november';
    14: Msg := 'label oscar';
    15: Msg := 'label papa';
    16: Msg := 'label quebec';
    17: Msg := 'label romeo';
    18: Msg := 'label sierra';
    19: Msg := 'label tango';
  end;
end;

procedure MakeGrid(R, C: Integer);
begin
  SetLength(Grid, R, C);
end;

procedure MakeCube(X, Y, Z: Integer);
begin
  SetLength(Cube, X, Y, Z);
end;

function IsLess(const S1, S2: AnsiString): Boolean;
begin
  if S1 < S2 then Result := True else Result := False;
end;

function IsAtLeast(const S1, S2: AnsiString): Boolean;
begin
  if S1 >= S2 then Result := True else Result := False;
end;

function IsSame(const S1, S2: AnsiString): Boolean;
begin
  if S1 = S2 then Result := True else Result := False;
end;

function Accumulate(Start: Integer): Integer;
var
  Total, Count: Integer;

  procedure Add(V: Integer);
  begin
    Total := Total + V;
    Count := Count + 1;
  end;

begin
  Total := Start;
  Count := 0;
  Add(3);
  Add(4);
  Result := Total * 10 + Count;
end;

begin
  Rows := ParamCount + 2;
  Cols := Rows + 1;
  Depth := Cols + 1;
  A := ParamStr(0);
  B := ParamStr(1);
  Fill(Rows);
  if Msg <> '' then Inc(Rows);
  MakeGrid(Rows, Cols);
  MakeCube(Rows, Cols, Depth);
  ExitCode := Accumulate(Length(Grid));
  if IsLess(A, B) then Inc(ExitCode);
  if IsAtLeast(A, B) then Inc(ExitCode, 2);
  if IsSame(A, B) then Inc(ExitCode, 4);
  ExitCode := ExitCode + Length(Cube[0, 0]);
end.
