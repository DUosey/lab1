require 'set'
require 'time'

class VoteAnalyzer
  def initialize(file_path)
    @file_path = file_path
    @candidates = Set.new
    @votes = []
    @candidate_variations = {}
    @corrected_votes = []
    @vote_counts = Hash.new(0)
    @ip_votes = Hash.new { |h, k| h[k] = [] }
    @time_votes = Hash.new { |h, k| h[k] = [] }
  end

  def read_data
    File.open(@file_path, 'r') do |file|
      file.each_line do |line|
        next if line.strip.empty?
        
        # Парсим строку
        if match = line.match(/id: (\d+), time: ([\d\-: ]+), ip: ([\d\.]+), candidate: (.+)/)
          id, time_str, ip, candidate = match.captures
          time = Time.parse(time_str)
          
          @votes << { id: id, time: time, ip: ip, candidate: candidate.strip }
          @candidates.add(candidate.strip)
          @ip_votes[ip] << { time: time, candidate: candidate.strip }
          @time_votes[time.to_i] << { ip: ip, candidate: candidate.strip }
        end
      end
    end
    puts "Прочитано #{@votes.size} голосов"
    puts "Уникальных кандидатов: #{@candidates.size}"
  end

  # Алгоритм Левенштейна для вычисления расстояния между строками
  def levenshtein_distance(s, t)
    m = s.length
    n = t.length
    return m if n == 0
    return n if m == 0

    d = Array.new(m + 1) { Array.new(n + 1) }

    (0..m).each { |i| d[i][0] = i }
    (0..n).each { |j| d[0][j] = j }

    (1..n).each do |j|
      (1..m).each do |i|
        d[i][j] = if s[i - 1] == t[j - 1]
                    d[i - 1][j - 1]
                  else
                    [d[i - 1][j] + 1,     # удаление
                     d[i][j - 1] + 1,     # вставка
                     d[i - 1][j - 1] + 1].min  # замена
                  end
      end
    end

    d[m][n]
  end

  # Находим наиболее вероятного кандидата для исправления опечатки
  def find_best_candidate(name)
    return name if @candidates.include?(name)
    
    # Кэшируем результаты для ускорения
    @candidate_variations[name] ||= begin
      best_candidate = nil
      best_distance = 3 # Максимально допустимое расстояние
      
      @candidates.each do |candidate|
        distance = levenshtein_distance(name, candidate)
        if distance < best_distance
          best_distance = distance
          best_candidate = candidate
        end
        
        # Если нашли идеальное совпадение с небольшим расстоянием, выходим раньше
        break if best_distance == 0
      end
      
      best_candidate
    end
    
    @candidate_variations[name]
  end

  # Исправляем опечатки в голосах
  def correct_typos
    puts "Исправление опечаток..."
    
    @votes.each_with_index do |vote, index|
      original_name = vote[:candidate]
      corrected_name = find_best_candidate(original_name)
      
      if corrected_name
        @corrected_votes << vote.merge(corrected_candidate: corrected_name)
        @vote_counts[corrected_name] += 1
      else
        # Если не нашли подходящего кандидата, оставляем как есть
        @corrected_votes << vote.merge(corrected_candidate: original_name)
        @vote_counts[original_name] += 1
      end
      
      # Прогресс-бар для больших файлов
      if index % 10000 == 0
        puts "Обработано #{index}/#{@votes.size} голосов"
      end
    end
  end

  # Анализируем голосование на предмет подозрительной активности
  def analyze_fraud
    puts "Анализ накруток..."
    
    # 1. Анализ по IP: несколько голосов с одного IP за короткое время
    suspicious_ips = {}
    @ip_votes.each do |ip, votes|
      votes.sort_by! { |v| v[:time] }
      
      # Проверяем временные промежутки
      rapid_votes = 0
      votes.each_cons(2) do |v1, v2|
        if (v2[:time] - v1[:time]) < 60 # Меньше минуты между голосами
          rapid_votes += 1
        end
      end
      
      suspicious_ips[ip] = rapid_votes if rapid_votes > 5
    end
    
    # 2. Анализ по времени: аномальная активность в определенные периоды
    time_buckets = Hash.new(0)
    @corrected_votes.each do |vote|
      time_bucket = vote[:time].to_i / 300 # 5-минутные интервалы
      time_buckets[time_bucket] += 1
    end
    
    # Находим периоды с аномальной активностью
    avg_votes_per_bucket = @corrected_votes.size.to_f / time_buckets.size
    anomalous_buckets = time_buckets.select { |_, count| count > avg_votes_per_bucket * 3 }
    
    # 3. Связываем подозрительную активность с кандидатами
    candidate_suspicion = Hash.new(0)
    
    @corrected_votes.each do |vote|
      ip = vote[:ip]
      time_bucket = vote[:time].to_i / 300
      candidate = vote[:corrected_candidate]
      
      # Увеличиваем подозрительность если голос с подозрительного IP
      candidate_suspicion[candidate] += 1 if suspicious_ips[ip]
      
      # Увеличиваем подозрительность если голос в аномальный период
      candidate_suspicion[candidate] += 1 if anomalous_buckets[time_bucket]
    end
    
    # Сортируем кандидатов по уровню подозрительности
    suspicious_candidates = candidate_suspicion.sort_by { |_, score| -score }
    
    puts "Наиболее подозрительные кандидаты:"
    suspicious_candidates.first(10).each do |candidate, score|
      puts "#{candidate}: #{score} баллов подозрительности"
    end
    
    suspicious_candidates.first(2).map(&:first)
  end

  # Основной метод анализа
  def analyze
    read_data
    correct_typos
    
    # Выводим топ-10 кандидатов
    top_candidates = @vote_counts.sort_by { |_, count| -count }.first(20)
    puts "\nТоп-20 кандидатов после исправления опечаток:"
    top_candidates.each_with_index do |(candidate, count), index|
      puts "#{index + 1}. #{candidate}: #{count} голосов"
    end
    
    # Ищем накрутки
    fraudulent_candidates = analyze_fraud
    
    puts "\nРезультат:"
    puts "Наиболее вероятные недобросовестные участники: #{fraudulent_candidates.join(' и ')}"
    
    { top_candidates: top_candidates, fraudulent_candidates: fraudulent_candidates }
  end
end

# Запуск анализа
if __FILE__ == $0
  analyzer = VoteAnalyzer.new('votes_19.txt')
  results = analyzer.analyze
end